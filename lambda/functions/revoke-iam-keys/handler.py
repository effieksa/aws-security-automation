"""
=============================================================================
Lambda Function: revoke-iam-keys
=============================================================================
Trigger:   EventBridge rule matching GuardDuty findings:
             - UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration
             - UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B
             - Stealth:IAMUser/PasswordPolicyChange
             - Policy:IAMUser/RootCredentialUsage
             - UnauthorizedAccess:IAMUser/TorIPCaller
             - Impact:IAMUser/AnomalousBehavior
             - CredentialAccess:IAMUser/AnomalousBehavior

Action:    Credential containment:
             1. Disable the compromised access key immediately
             2. Attach explicit deny policy to the IAM user (belt + suspenders)
             3. Invalidate all active console sessions
             4. For root credential usage: alert immediately (cannot disable root)
             5. Log all actions to DynamoDB audit table
             6. Notify Slack + PagerDuty via SNS

MITRE ATT&CK T1552.005 — Cloud Instance Metadata API
NIST 800-53 IR-4 — Incident Handling
=============================================================================
"""

import json
import sys
from datetime import datetime, timezone

sys.path.insert(0, "/opt/python")

from utils import (
    aws_client,
    get_logger,
    is_high_severity,
    parse_guardduty_finding,
    remediation_handler,
    send_slack_notification,
    write_audit_record,
)

log = get_logger(__name__)

IAM_REMEDIATION_FINDINGS = {
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration",
    "UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B",
    "UnauthorizedAccess:IAMUser/TorIPCaller",
    "Impact:IAMUser/AnomalousBehavior",
    "CredentialAccess:IAMUser/AnomalousBehavior",
    "Exfiltration:IAMUser/AnomalousBehavior",
    "DefenseEvasion:IAMUser/AnomalousBehavior",
}

ROOT_CREDENTIAL_FINDINGS = {
    "Policy:IAMUser/RootCredentialUsage",
}

POLICY_CHANGE_FINDINGS = {
    "Stealth:IAMUser/PasswordPolicyChange",
    "Stealth:IAMUser/CloudTrailLoggingDisabled",
}

# Explicit deny policy — blocks all IAM actions for the compromised user
QUARANTINE_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityQuarantineDenyAll",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {
                "StringEquals": {
                    "aws:PrincipalTag/security:quarantined": "true"
                }
            },
        }
    ],
})

EXPLICIT_DENY_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityAutomationExplicitDeny",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
        }
    ],
})


@remediation_handler
def handler(event: dict, context) -> dict:
    finding = parse_guardduty_finding(event)
    if not finding:
        return {"actions_taken": [], "skipped": True, "reason": "unparseable-event"}

    finding_type = finding["finding_type"]
    severity = finding["severity"]
    account_id = finding["account_id"]
    region = finding["region"]
    finding_id = finding["finding_id"]

    # Extract IAM principal from finding
    resource = finding.get("resource", {})
    access_key_details = resource.get("accessKeyDetails", {})
    user_name = access_key_details.get("userName", "")
    access_key_id = access_key_details.get("accessKeyId", "")
    principal_type = access_key_details.get("principalType", "")

    log.info(f"IAM finding: type={finding_type} user={user_name} key={access_key_id} principal={principal_type}")

    actions = []

    if finding_type in ROOT_CREDENTIAL_FINDINGS:
        # Cannot disable root credentials — alert immediately with escalation
        actions = handle_root_credential_usage(finding, account_id, region)

    elif finding_type in POLICY_CHANGE_FINDINGS:
        # Policy changes — alert and audit, check if CloudTrail was disabled
        actions = handle_policy_change(finding, finding_type, region)

    elif finding_type in IAM_REMEDIATION_FINDINGS or is_high_severity(severity):
        if not user_name and not access_key_id:
            log.warning(f"No IAM principal in finding {finding_id}")
            actions = ["alert-sent-no-principal"]
        else:
            actions = revoke_credentials(
                user_name=user_name,
                access_key_id=access_key_id,
                principal_type=principal_type,
                finding_id=finding_id,
                finding_type=finding_type,
            )
    else:
        actions = ["alert-sent"]

    send_slack_notification(
        finding_title=finding["title"],
        finding_type=finding_type,
        severity=severity,
        resource=f"IAM:{user_name or 'root'} key:{access_key_id or 'N/A'}",
        actions_taken=actions,
        account_id=account_id,
        region=region,
        finding_id=finding_id,
    )

    write_audit_record(
        finding_id=finding_id,
        finding_type=finding_type,
        resource_id=f"iam:{user_name}:{access_key_id}",
        actions_taken=actions,
        success=True,
        metadata={
            "user_name": user_name,
            "access_key_id": access_key_id,
            "principal_type": principal_type,
            "finding_severity": severity,
        },
    )

    return {
        "user_name": user_name,
        "access_key_id": access_key_id,
        "finding_type": finding_type,
        "severity": severity,
        "actions_taken": actions,
    }


def revoke_credentials(
    user_name: str,
    access_key_id: str,
    principal_type: str,
    finding_id: str,
    finding_type: str,
) -> list:
    """
    Revoke compromised IAM credentials.

    For IAM Users:
      1. Disable the specific access key
      2. Attach explicit deny inline policy
      3. Tag user as quarantined
      4. Invalidate active console sessions

    For assumed roles (instance profiles, etc.):
      1. Revoke active sessions via sts:RevokeSession
      2. Tag the role
    """
    iam = aws_client("iam")
    actions = []
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # ── Disable the access key ─────────────────────────────────────────────────
    if access_key_id:
        try:
            iam.update_access_key(
                UserName=user_name,
                AccessKeyId=access_key_id,
                Status="Inactive",
            )
            actions.append(f"access-key-disabled:{access_key_id}")
            log.info(f"Access key {access_key_id} disabled for user {user_name}")
        except iam.exceptions.NoSuchEntityException:
            log.warning(f"Access key {access_key_id} not found — may already be deleted")
            actions.append(f"access-key-not-found:{access_key_id}")
        except Exception as e:
            log.error(f"Failed to disable access key {access_key_id}: {e}")
            actions.append(f"error-disabling-key:{str(e)[:100]}")

    # ── Attach explicit deny policy to IAM user ────────────────────────────────
    if user_name and principal_type not in ("AssumedRole", "FederatedUser"):
        policy_name = f"SecurityQuarantine-{finding_id[:8]}"
        try:
            iam.put_user_policy(
                UserName=user_name,
                PolicyName=policy_name,
                PolicyDocument=EXPLICIT_DENY_POLICY,
            )
            actions.append(f"explicit-deny-policy-attached:{policy_name}")
            log.info(f"Explicit deny policy attached to user {user_name}")
        except Exception as e:
            log.error(f"Failed to attach deny policy to {user_name}: {e}")
            actions.append(f"error-attaching-policy:{str(e)[:100]}")

        # ── Tag user as quarantined ────────────────────────────────────────────
        try:
            iam.tag_user(
                UserName=user_name,
                Tags=[
                    {"Key": "security:quarantined", "Value": "true"},
                    {"Key": "security:quarantine-reason", "Value": finding_type[:255]},
                    {"Key": "security:quarantine-finding-id", "Value": finding_id},
                    {"Key": "security:quarantine-timestamp", "Value": timestamp},
                ],
            )
            actions.append("user-tagged-quarantined")
        except Exception as e:
            log.error(f"Failed to tag user {user_name}: {e}")

        # ── Invalidate console sessions ────────────────────────────────────────
        try:
            iam.update_login_profile(
                UserName=user_name,
                PasswordResetRequired=True,
            )
            actions.append("console-session-invalidated")
            log.info(f"Console session invalidated for user {user_name}")
        except iam.exceptions.NoSuchEntityException:
            log.info(f"User {user_name} has no console access — skipping session invalidation")
        except Exception as e:
            log.error(f"Failed to invalidate console session for {user_name}: {e}")

    # ── For assumed roles — revoke active sessions ─────────────────────────────
    if principal_type == "AssumedRole":
        try:
            # Revoke all sessions older than now by setting a deny policy with DateLessThan condition
            iam_role_name = user_name.split("/")[-1] if "/" in user_name else user_name
            revoke_policy = json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {
                        "DateLessThan": {
                            "aws:TokenIssueTime": timestamp
                        }
                    }
                }]
            })
            iam.put_role_policy(
                RoleName=iam_role_name,
                PolicyName=f"RevokeOldSessions-{finding_id[:8]}",
                PolicyDocument=revoke_policy,
            )
            actions.append(f"role-sessions-revoked:{iam_role_name}")
            log.info(f"Active sessions revoked for role {iam_role_name}")
        except Exception as e:
            log.error(f"Failed to revoke role sessions: {e}")
            actions.append(f"error-revoking-sessions:{str(e)[:100]}")

    return actions


def handle_root_credential_usage(finding: dict, account_id: str, region: str) -> list:
    """
    Root credential usage cannot be blocked programmatically.
    Alert with maximum urgency and provide investigation context.
    """
    log.critical(f"ROOT CREDENTIAL USAGE DETECTED in account {account_id}!")

    # Send a separate high-priority SNS message for root usage
    sns = aws_client("sns")
    topic_arn = __import__("os").environ.get("SNS_TOPIC_ARN", "")

    if topic_arn:
        try:
            sns.publish(
                TopicArn=topic_arn,
                Subject=f"CRITICAL: Root Credential Usage — Account {account_id}",
                Message=json.dumps({
                    "severity": "CRITICAL",
                    "title": "ROOT CREDENTIAL USAGE DETECTED",
                    "account": account_id,
                    "region": region,
                    "finding": finding["title"],
                    "immediate_actions": [
                        "1. Verify this was authorized (check with account owner)",
                        "2. If unauthorized: rotate root credentials immediately",
                        "3. Enable MFA on root account if not already enabled",
                        "4. Review CloudTrail for all root actions in last 24 hours",
                        "5. Consider enabling SCP to deny root API calls",
                    ],
                    "runbook": "https://wiki.internal/runbooks/root-credential-usage",
                }),
                MessageAttributes={
                    "severity": {"DataType": "String", "StringValue": "CRITICAL"},
                    "pagerduty_escalate": {"DataType": "String", "StringValue": "true"},
                },
            )
        except Exception as e:
            log.error(f"Failed to send root credential alert: {e}")

    return ["critical-alert-sent", "manual-investigation-required", "cannot-auto-remediate-root"]


def handle_policy_change(finding: dict, finding_type: str, region: str) -> list:
    """Handle IAM policy changes — alert and check if CloudTrail was disabled."""
    actions = ["alert-sent"]

    if "CloudTrailLoggingDisabled" in finding_type:
        # Re-enable CloudTrail if it was disabled
        cloudtrail = aws_client("cloudtrail", region)
        try:
            trails = cloudtrail.list_trails().get("Trails", [])
            for trail in trails:
                trail_arn = trail.get("TrailARN", "")
                status = cloudtrail.get_trail_status(Name=trail_arn)
                if not status.get("IsLogging"):
                    cloudtrail.start_logging(Name=trail_arn)
                    actions.append(f"cloudtrail-re-enabled:{trail_arn}")
                    log.warning(f"CloudTrail re-enabled: {trail_arn}")
        except Exception as e:
            log.error(f"Failed to re-enable CloudTrail: {e}")
            actions.append(f"error-re-enabling-cloudtrail:{str(e)[:100]}")

    return actions
