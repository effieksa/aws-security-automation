"""
=============================================================================
Lambda Function: isolate-ec2
=============================================================================
Trigger:   EventBridge rule matching GuardDuty findings:
             - UnauthorizedAccess:EC2/SSHBruteForce
             - CryptoCurrency:EC2/BitcoinTool.B!DNS
             - Backdoor:EC2/C&CActivity.B!DNS
             - Trojan:EC2/BlackholeTraffic
             - UnauthorizedAccess:EC2/TorClient
             - Recon:EC2/PortProbing

Action:    Containment — isolate the compromised EC2 instance by:
             1. Attach quarantine security group (deny all ingress/egress)
             2. Remove all existing security groups
             3. Tag instance as quarantined with finding metadata
             4. Capture instance snapshot for forensics
             5. Send enriched alert to Slack via SNS

MITRE ATT&CK Response: Containment phase (RS.CO-3)
NIST 800-61: Containment, Eradication and Recovery
=============================================================================
"""

import json
import os
import sys

sys.path.insert(0, "/opt/python")

import boto3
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

# GuardDuty finding types that should trigger EC2 isolation
ISOLATION_FINDING_TYPES = {
    "UnauthorizedAccess:EC2/SSHBruteForce",
    "UnauthorizedAccess:EC2/RDPBruteForce",
    "CryptoCurrency:EC2/BitcoinTool.B!DNS",
    "CryptoCurrency:EC2/BitcoinTool.B",
    "Backdoor:EC2/C&CActivity.B!DNS",
    "Backdoor:EC2/C&CActivity.B",
    "Trojan:EC2/BlackholeTraffic",
    "Trojan:EC2/DropPoint",
    "UnauthorizedAccess:EC2/TorClient",
    "UnauthorizedAccess:EC2/TorRelay",
    "Recon:EC2/PortProbing",
    "Behavior:EC2/NetworkPortUnusual",
}

# Finding types that alert only — do not isolate automatically
ALERT_ONLY_TYPES = {
    "Recon:EC2/Portscan",
    "UnauthorizedAccess:EC2/MetadataDNSRebind",
}


@remediation_handler
def handler(event: dict, context) -> dict:
    """
    Main Lambda handler — processes GuardDuty EC2 findings.
    """
    finding = parse_guardduty_finding(event)
    if not finding:
        log.warning("Could not parse finding from event")
        return {"actions_taken": [], "skipped": True, "reason": "unparseable-event"}

    finding_type = finding["finding_type"]
    severity = finding["severity"]
    account_id = finding["account_id"]
    region = finding["region"]
    finding_id = finding["finding_id"]

    log.info(f"Processing finding: type={finding_type} severity={severity} account={account_id}")

    # Extract EC2 instance ID from finding
    resource = finding.get("resource", {})
    instance_details = resource.get("instanceDetails", {})
    instance_id = instance_details.get("instanceId")

    if not instance_id:
        log.warning(f"No EC2 instance ID in finding {finding_id}")
        return {"actions_taken": [], "skipped": True, "reason": "no-instance-id"}

    # Determine action based on finding type and severity
    if finding_type in ALERT_ONLY_TYPES:
        log.info(f"Alert-only finding type: {finding_type} — skipping isolation")
        actions = ["alert-sent"]
    elif finding_type in ISOLATION_FINDING_TYPES or is_high_severity(severity):
        log.warning(f"HIGH/CRITICAL finding — isolating instance {instance_id}")
        actions = isolate_instance(instance_id, region, finding_id, finding_type)
    else:
        log.info(f"Finding type {finding_type} at {severity} — alert only")
        actions = ["alert-sent"]

    # Notify regardless of action
    send_slack_notification(
        finding_title=finding["title"],
        finding_type=finding_type,
        severity=severity,
        resource=instance_id,
        actions_taken=actions,
        account_id=account_id,
        region=region,
        finding_id=finding_id,
    )

    # Write audit record
    write_audit_record(
        finding_id=finding_id,
        finding_type=finding_type,
        resource_id=instance_id,
        actions_taken=actions,
        success=True,
        metadata={
            "instance_id": instance_id,
            "finding_severity": severity,
            "vpc_id": instance_details.get("networkInterfaces", [{}])[0].get("vpcId", ""),
            "image_id": instance_details.get("imageId", ""),
            "instance_type": instance_details.get("instanceType", ""),
        },
    )

    return {
        "instance_id": instance_id,
        "finding_type": finding_type,
        "severity": severity,
        "actions_taken": actions,
    }


def isolate_instance(instance_id: str, region: str, finding_id: str, finding_type: str) -> list:
    """
    Isolate a compromised EC2 instance.

    Steps:
      1. Get or create the quarantine security group for the instance's VPC
      2. Remove all current security groups from the instance
      3. Attach the quarantine security group (blocks all traffic)
      4. Tag the instance as quarantined
      5. Create EBS snapshot for forensic analysis
    """
    ec2 = aws_client("ec2", region)
    actions = []

    try:
        # ── Step 1: Get instance details ─────────────────────────────────────
        response = ec2.describe_instances(InstanceIds=[instance_id])
        reservations = response.get("Reservations", [])
        if not reservations:
            log.error(f"Instance {instance_id} not found")
            return ["error-instance-not-found"]

        instance = reservations[0]["Instances"][0]
        vpc_id = instance.get("VpcId")
        current_sgs = [sg["GroupId"] for sg in instance.get("SecurityGroups", [])]
        instance_state = instance.get("State", {}).get("Name")

        log.info(f"Instance {instance_id}: state={instance_state} vpc={vpc_id} sgs={current_sgs}")

        if instance_state == "terminated":
            log.warning(f"Instance {instance_id} already terminated — skipping isolation")
            return ["skipped-instance-terminated"]

        # ── Step 2: Get or create quarantine security group ───────────────────
        quarantine_sg_id = get_or_create_quarantine_sg(ec2, vpc_id, region)
        actions.append(f"quarantine-sg-retrieved:{quarantine_sg_id}")

        # ── Step 3: Replace security groups with quarantine SG ────────────────
        ec2.modify_instance_attribute(
            InstanceId=instance_id,
            Groups=[quarantine_sg_id],
        )
        actions.append(f"security-groups-replaced:removed={current_sgs}")
        log.info(f"Instance {instance_id} security groups replaced with quarantine SG")

        # ── Step 4: Tag instance as quarantined ───────────────────────────────
        from datetime import datetime, timezone
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ec2.create_tags(
            Resources=[instance_id],
            Tags=[
                {"Key": "security:quarantined", "Value": "true"},
                {"Key": "security:quarantine-reason", "Value": finding_type[:255]},
                {"Key": "security:quarantine-finding-id", "Value": finding_id[:255]},
                {"Key": "security:quarantine-timestamp", "Value": timestamp},
                {"Key": "security:original-security-groups", "Value": json.dumps(current_sgs)[:255]},
                {"Key": "security:automated-response", "Value": "isolation-applied"},
            ],
        )
        actions.append("instance-tagged-quarantined")

        # ── Step 5: Create forensic snapshot ──────────────────────────────────
        snapshot_ids = create_forensic_snapshots(ec2, instance, finding_id, region)
        if snapshot_ids:
            actions.append(f"forensic-snapshots-created:{snapshot_ids}")

        log.info(f"Instance {instance_id} successfully isolated. Actions: {actions}")

    except ec2.exceptions.ClientError as e:
        error_code = e.response["Error"]["Code"]
        log.error(f"AWS API error isolating {instance_id}: {error_code} — {e}")
        actions.append(f"error:{error_code}")
    except Exception as e:
        log.exception(f"Unexpected error isolating {instance_id}: {e}")
        actions.append(f"error:{str(e)[:100]}")

    return actions


def get_or_create_quarantine_sg(ec2_client, vpc_id: str, region: str) -> str:
    """
    Get the quarantine security group for the VPC, or create it if it doesn't exist.
    The quarantine SG has no inbound or outbound rules — complete network isolation.
    """
    sg_name = "security-quarantine-sg"

    # Check if it already exists
    try:
        response = ec2_client.describe_security_groups(
            Filters=[
                {"Name": "group-name", "Values": [sg_name]},
                {"Name": "vpc-id", "Values": [vpc_id]},
            ]
        )
        if response["SecurityGroups"]:
            sg_id = response["SecurityGroups"][0]["GroupId"]
            log.info(f"Found existing quarantine SG: {sg_id}")
            return sg_id
    except Exception as e:
        log.warning(f"Error checking for existing quarantine SG: {e}")

    # Create quarantine SG with no rules
    log.info(f"Creating quarantine SG in VPC {vpc_id}")
    response = ec2_client.create_security_group(
        GroupName=sg_name,
        Description="SECURITY QUARANTINE — automated incident response — NO TRAFFIC ALLOWED",
        VpcId=vpc_id,
        TagSpecifications=[{
            "ResourceType": "security-group",
            "Tags": [
                {"Key": "Name", "Value": sg_name},
                {"Key": "security:purpose", "Value": "quarantine"},
                {"Key": "security:managed-by", "Value": "automated-response"},
            ],
        }],
    )
    sg_id = response["GroupId"]

    # Remove the default outbound rule (allow all egress)
    try:
        ec2_client.revoke_security_group_egress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )
    except Exception:
        pass  # Default rule may not exist

    log.info(f"Quarantine SG created: {sg_id} (no inbound or outbound rules)")
    return sg_id


def create_forensic_snapshots(ec2_client, instance: dict, finding_id: str, region: str) -> list:
    """
    Create EBS snapshots of all volumes attached to the compromised instance.
    These are used for forensic analysis without modifying the running instance.
    """
    snapshot_ids = []
    volumes = instance.get("BlockDeviceMappings", [])

    for mapping in volumes:
        ebs = mapping.get("Ebs", {})
        volume_id = ebs.get("VolumeId")
        if not volume_id:
            continue

        try:
            response = ec2_client.create_snapshot(
                VolumeId=volume_id,
                Description=f"FORENSIC SNAPSHOT — finding {finding_id} — instance {instance['InstanceId']}",
                TagSpecifications=[{
                    "ResourceType": "snapshot",
                    "Tags": [
                        {"Key": "security:purpose", "Value": "forensics"},
                        {"Key": "security:finding-id", "Value": finding_id},
                        {"Key": "security:source-instance", "Value": instance["InstanceId"]},
                        {"Key": "security:device", "Value": mapping.get("DeviceName", "unknown")},
                    ],
                }],
            )
            snapshot_ids.append(response["SnapshotId"])
            log.info(f"Forensic snapshot created: {response['SnapshotId']} for volume {volume_id}")
        except Exception as e:
            log.error(f"Failed to snapshot volume {volume_id}: {e}")

    return snapshot_ids
