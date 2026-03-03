"""
=============================================================================
Lambda Function: s3-remediation
=============================================================================
Trigger:   EventBridge rule matching:
             - Macie findings (sensitive data discovered in S3)
             - Config rules (S3 public access, encryption, versioning)
             - Security Hub S3 controls

Action:    S3 bucket security remediation:
             1. Block public access on any public S3 bucket
             2. Enable default encryption (KMS) on unencrypted buckets
             3. Enable versioning on buckets without it
             4. Remove overly permissive bucket policies
             5. Enable access logging on production buckets
             6. For Macie PII findings: apply bucket policy restricting access

NIST 800-53 SC-28 (Protection of Information at Rest)
PCI DSS 3.4 (Render PAN unreadable anywhere it is stored)
=============================================================================
"""

import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, "/opt/python")

from utils import (
    aws_client,
    get_logger,
    parse_security_hub_finding,
    remediation_handler,
    send_slack_notification,
    write_audit_record,
)

log = get_logger(__name__)


@remediation_handler
def handler(event: dict, context) -> dict:
    source = event.get("source", "")
    actions = []
    bucket_name = ""
    finding_id = ""
    finding_type = ""
    severity = "MEDIUM"
    account_id = event.get("account", "")
    region = event.get("region", "us-east-1")

    if "macie" in source:
        bucket_name, finding_type, finding_id, severity, actions = handle_macie_finding(event)
    elif "securityhub" in source:
        finding = parse_security_hub_finding(event)
        bucket_name = extract_s3_bucket(finding.get("resources", []))
        finding_type = finding.get("finding_type", "")
        finding_id = finding.get("finding_id", "")
        severity = finding.get("severity", "MEDIUM")
        if bucket_name:
            actions = remediate_s3_bucket(bucket_name, finding_type, region)
    elif "config" in source:
        bucket_name, finding_type, finding_id, actions = handle_config_finding(event, region)

    if bucket_name:
        send_slack_notification(
            finding_title=f"S3 Security Remediation: {finding_type}",
            finding_type=finding_type,
            severity=severity,
            resource=f"s3://{bucket_name}",
            actions_taken=actions,
            account_id=account_id,
            region=region,
            finding_id=finding_id,
        )
        write_audit_record(
            finding_id=finding_id,
            finding_type=finding_type,
            resource_id=f"s3:{bucket_name}",
            actions_taken=actions,
            success=True,
        )

    return {"bucket": bucket_name, "actions_taken": actions}


def handle_macie_finding(event: dict):
    """Process Amazon Macie sensitive data findings."""
    detail = event.get("detail", {})
    finding_id = detail.get("id", "")
    finding_type = detail.get("type", "")
    severity_label = detail.get("severity", {}).get("description", "MEDIUM")

    # Extract bucket from Macie finding
    resources = detail.get("resourcesAffected", {})
    s3_bucket = resources.get("s3Bucket", {})
    bucket_name = s3_bucket.get("name", "")
    bucket_arn = s3_bucket.get("arn", "")
    public_access = s3_bucket.get("publicAccess", {})
    encryption = s3_bucket.get("defaultServerSideEncryption", {})

    log.info(f"Macie finding: bucket={bucket_name} type={finding_type} severity={severity_label}")

    actions = []
    region = event.get("region", "us-east-1")

    if not bucket_name:
        return bucket_name, finding_type, finding_id, severity_label, ["no-bucket-in-finding"]

    # Block public access immediately
    if public_access.get("effectivePermission") != "NOT_PUBLIC":
        block_actions = block_s3_public_access(bucket_name, region)
        actions.extend(block_actions)

    # Encrypt if not encrypted
    enc_type = encryption.get("type", "")
    if enc_type not in ("aws:kms", "AES256"):
        enc_actions = enable_s3_encryption(bucket_name, region)
        actions.extend(enc_actions)

    # Apply restrictive bucket policy for PII findings
    if "SensitiveData" in finding_type or "PII" in finding_type:
        policy_actions = apply_restrictive_bucket_policy(bucket_name, region)
        actions.extend(policy_actions)

    return bucket_name, finding_type, finding_id, severity_label, actions


def handle_config_finding(event: dict, region: str):
    """Process AWS Config compliance violation."""
    detail = event.get("detail", {})
    config_rule = detail.get("configRuleName", "")
    resource_id = detail.get("resourceId", "")
    compliance = detail.get("newEvaluationResult", {}).get("complianceType", "")
    finding_id = f"config-{config_rule}-{resource_id}"

    if compliance != "NON_COMPLIANT":
        return resource_id, config_rule, finding_id, ["already-compliant"]

    bucket_name = resource_id if resource_id.startswith("arn:") is False else resource_id.split(":")[-1]
    actions = remediate_s3_bucket(bucket_name, config_rule, region)
    return bucket_name, config_rule, finding_id, actions


def remediate_s3_bucket(bucket_name: str, finding_type: str, region: str) -> list:
    """Run all applicable S3 remediation actions."""
    actions = []
    actions.extend(block_s3_public_access(bucket_name, region))
    actions.extend(enable_s3_encryption(bucket_name, region))
    actions.extend(enable_s3_versioning(bucket_name, region))
    actions.extend(enable_s3_access_logging(bucket_name, region))
    return actions


def block_s3_public_access(bucket_name: str, region: str) -> list:
    """Enable S3 Block Public Access on the bucket."""
    s3 = aws_client("s3", region)
    try:
        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        log.info(f"Public access blocked for s3://{bucket_name}")
        return [f"public-access-blocked:{bucket_name}"]
    except Exception as e:
        log.error(f"Failed to block public access for {bucket_name}: {e}")
        return [f"error-blocking-public-access:{str(e)[:100]}"]


def enable_s3_encryption(bucket_name: str, region: str) -> list:
    """Enable SSE-KMS encryption on the bucket."""
    s3 = aws_client("s3", region)
    kms_key_arn = os.environ.get("KMS_KEY_ARN", "")

    try:
        encryption_config = {
            "Rules": [{
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    **({"KMSMasterKeyID": kms_key_arn} if kms_key_arn else {}),
                },
                "BucketKeyEnabled": True,
            }]
        }
        s3.put_bucket_encryption(
            Bucket=bucket_name,
            ServerSideEncryptionConfiguration=encryption_config,
        )
        log.info(f"KMS encryption enabled for s3://{bucket_name}")
        return [f"encryption-enabled:{bucket_name}"]
    except Exception as e:
        log.error(f"Failed to enable encryption for {bucket_name}: {e}")
        return [f"error-enabling-encryption:{str(e)[:100]}"]


def enable_s3_versioning(bucket_name: str, region: str) -> list:
    """Enable versioning for data recovery."""
    s3 = aws_client("s3", region)
    try:
        s3.put_bucket_versioning(
            Bucket=bucket_name,
            VersioningConfiguration={"Status": "Enabled"},
        )
        log.info(f"Versioning enabled for s3://{bucket_name}")
        return [f"versioning-enabled:{bucket_name}"]
    except Exception as e:
        log.error(f"Failed to enable versioning for {bucket_name}: {e}")
        return [f"error-enabling-versioning:{str(e)[:100]}"]


def enable_s3_access_logging(bucket_name: str, region: str) -> list:
    """Enable server access logging to a central security logging bucket."""
    s3 = aws_client("s3", region)
    logging_bucket = os.environ.get("S3_LOGGING_BUCKET", f"security-access-logs-{region}")

    try:
        s3.put_bucket_logging(
            Bucket=bucket_name,
            BucketLoggingStatus={
                "LoggingEnabled": {
                    "TargetBucket": logging_bucket,
                    "TargetPrefix": f"s3-access-logs/{bucket_name}/",
                }
            },
        )
        log.info(f"Access logging enabled for s3://{bucket_name} → {logging_bucket}")
        return [f"access-logging-enabled:{bucket_name}"]
    except Exception as e:
        log.warning(f"Failed to enable access logging for {bucket_name}: {e}")
        return [f"warning-access-logging:{str(e)[:100]}"]


def apply_restrictive_bucket_policy(bucket_name: str, region: str) -> list:
    """Apply restrictive bucket policy after PII discovery — require HTTPS and deny public."""
    s3 = aws_client("s3", region)
    account_id = os.environ.get("AWS_ACCOUNT_ID", "")

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyNonHTTPS",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [
                    f"arn:aws:s3:::{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}/*",
                ],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            {
                "Sid": "DenyPublicAccess",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{bucket_name}/*",
                "Condition": {
                    "StringNotEquals": {
                        "aws:PrincipalAccount": account_id,
                    }
                },
            },
        ],
    }

    try:
        s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy))
        log.info(f"Restrictive policy applied to s3://{bucket_name}")
        return [f"restrictive-policy-applied:{bucket_name}"]
    except Exception as e:
        log.error(f"Failed to apply policy to {bucket_name}: {e}")
        return [f"error-applying-policy:{str(e)[:100]}"]


def extract_s3_bucket(resources: list) -> str:
    for r in resources:
        if r.get("Type") == "AwsS3Bucket":
            return r.get("Id", "").split(":")[-1]
    return ""
