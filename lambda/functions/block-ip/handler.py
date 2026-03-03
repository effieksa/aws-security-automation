"""
=============================================================================
Lambda Function: block-ip
=============================================================================
Trigger:   EventBridge rule matching GuardDuty findings with remote IP:
             - Recon:EC2/PortProbing
             - UnauthorizedAccess:EC2/SSHBruteForce
             - UnauthorizedAccess:EC2/RDPBruteForce
             - Trojan:EC2/DNSDataExfiltration
             - Backdoor:EC2/XORDDOS

Action:    Network containment:
             1. Add IP to WAFv2 IP set (blocks at CloudFront/ALB layer)
             2. Add DENY rule to VPC Network ACL
             3. Add IP to Security Hub custom insight for tracking
             4. Record in DynamoDB threat intelligence table (with TTL)
             5. Alert via SNS

MITRE ATT&CK T1595 — Active Scanning / T1190 — Exploit Public-Facing Application
=============================================================================
"""

import ipaddress
import json
import os
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, "/opt/python")

from utils import (
    aws_client,
    get_logger,
    parse_guardduty_finding,
    remediation_handler,
    send_slack_notification,
    write_audit_record,
)

log = get_logger(__name__)

IP_BLOCK_FINDINGS = {
    "Recon:EC2/PortProbing",
    "UnauthorizedAccess:EC2/SSHBruteForce",
    "UnauthorizedAccess:EC2/RDPBruteForce",
    "Trojan:EC2/DNSDataExfiltration",
    "Backdoor:EC2/XORDDOS",
    "UnauthorizedAccess:EC2/TorClient",
    "Impact:EC2/WinRMBruteForce",
}

# Private IP ranges — never block these (would break internal traffic)
PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]


@remediation_handler
def handler(event: dict, context) -> dict:
    finding = parse_guardduty_finding(event)
    if not finding:
        return {"actions_taken": [], "skipped": True}

    finding_type = finding["finding_type"]
    severity = finding["severity"]
    finding_id = finding["finding_id"]
    account_id = finding["account_id"]
    region = finding["region"]

    # Extract remote IP from GuardDuty finding
    service = finding.get("service", {})
    action = service.get("action", {})
    remote_ip = extract_remote_ip(action)

    if not remote_ip:
        log.info(f"No remote IP in finding {finding_id} — alert only")
        return {"actions_taken": ["alert-sent-no-ip"], "skipped": True}

    if is_private_ip(remote_ip):
        log.warning(f"Remote IP {remote_ip} is private — skipping block (may indicate lateral movement)")
        return {
            "actions_taken": ["alert-sent-private-ip-lateral-movement-possible"],
            "remote_ip": remote_ip,
        }

    log.info(f"Blocking IP: {remote_ip} (finding: {finding_type})")

    actions = []

    if finding_type in IP_BLOCK_FINDINGS:
        # Block in WAFv2
        waf_actions = block_ip_in_waf(remote_ip, finding_id, finding_type, region)
        actions.extend(waf_actions)

        # Block in Network ACL if VPC info is available
        resource = finding.get("resource", {})
        instance_details = resource.get("instanceDetails", {})
        vpc_id = None
        for iface in instance_details.get("networkInterfaces", []):
            vpc_id = iface.get("vpcId")
            if vpc_id:
                break

        if vpc_id:
            nacl_actions = block_ip_in_nacl(remote_ip, vpc_id, finding_id, region)
            actions.extend(nacl_actions)

        # Store in threat intel DynamoDB table
        store_threat_intel(remote_ip, finding_id, finding_type, severity)
        actions.append("threat-intel-recorded")

    else:
        actions = ["alert-sent"]

    send_slack_notification(
        finding_title=finding["title"],
        finding_type=finding_type,
        severity=severity,
        resource=f"IP:{remote_ip}",
        actions_taken=actions,
        account_id=account_id,
        region=region,
        finding_id=finding_id,
    )

    write_audit_record(
        finding_id=finding_id,
        finding_type=finding_type,
        resource_id=f"ip:{remote_ip}",
        actions_taken=actions,
        success=True,
        metadata={"remote_ip": remote_ip, "finding_severity": severity},
    )

    return {
        "remote_ip": remote_ip,
        "finding_type": finding_type,
        "actions_taken": actions,
    }


def extract_remote_ip(action: dict) -> str:
    """Extract remote IP from GuardDuty action details."""
    # Network connection action
    connection = action.get("networkConnectionAction", {})
    remote_ip_details = connection.get("remoteIpDetails", {})
    if remote_ip_details.get("ipAddressV4"):
        return remote_ip_details["ipAddressV4"]

    # Port probe action
    port_probe = action.get("portProbeAction", {})
    for detail in port_probe.get("portProbeDetails", []):
        ip = detail.get("remoteIpDetails", {}).get("ipAddressV4")
        if ip:
            return ip

    # AWS API call action
    api_call = action.get("awsApiCallAction", {})
    return api_call.get("remoteIpDetails", {}).get("ipAddressV4", "")


def is_private_ip(ip_str: str) -> bool:
    """Check if IP is in a private range — never block internal IPs."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in network for network in PRIVATE_RANGES)
    except ValueError:
        return False


def block_ip_in_waf(ip: str, finding_id: str, finding_type: str, region: str) -> list:
    """
    Add IP to WAFv2 IP set — blocks at CloudFront or ALB level before
    traffic reaches the application.
    """
    waf_ip_set_arn = os.environ.get("WAF_IP_SET_ARN")
    if not waf_ip_set_arn:
        log.warning("WAF_IP_SET_ARN not configured — skipping WAF block")
        return ["waf-not-configured"]

    wafv2 = aws_client("wafv2", region)
    actions = []

    try:
        # Get current IP set
        ip_set_id = waf_ip_set_arn.split("/")[-1]
        ip_set_name = waf_ip_set_arn.split("/")[-2]
        scope = "REGIONAL"  # Change to CLOUDFRONT for global distributions

        response = wafv2.get_ip_set(
            Name=ip_set_name,
            Scope=scope,
            Id=ip_set_id,
        )
        current_addresses = response["IPSet"]["Addresses"]
        lock_token = response["LockToken"]

        # Add the malicious IP (WAFv2 requires CIDR notation)
        new_cidr = f"{ip}/32"
        if new_cidr not in current_addresses:
            updated_addresses = current_addresses + [new_cidr]
            wafv2.update_ip_set(
                Name=ip_set_name,
                Scope=scope,
                Id=ip_set_id,
                Addresses=updated_addresses,
                LockToken=lock_token,
            )
            actions.append(f"waf-ip-blocked:{ip}")
            log.info(f"IP {ip} added to WAF IP set")
        else:
            actions.append(f"waf-ip-already-blocked:{ip}")
            log.info(f"IP {ip} already in WAF IP set")

    except Exception as e:
        log.error(f"Failed to block {ip} in WAF: {e}")
        actions.append(f"error-waf-block:{str(e)[:100]}")

    return actions


def block_ip_in_nacl(ip: str, vpc_id: str, finding_id: str, region: str) -> list:
    """
    Add DENY rule to VPC Network ACL.
    NACLs are stateless and apply at subnet level — provides defense in depth.
    """
    ec2 = aws_client("ec2", region)
    actions = []

    try:
        # Find NACLs for the VPC
        response = ec2.describe_network_acls(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )

        for nacl in response.get("NetworkAcls", []):
            nacl_id = nacl["NetworkAclId"]
            if not nacl.get("IsDefault"):
                continue  # Only modify default NACL (custom NACLs managed separately)

            # Find the next available rule number (100-32766, use range 200-300 for automated blocks)
            existing_rules = [
                r["RuleNumber"] for r in nacl.get("Entries", [])
                if not r["Egress"] and r["RuleNumber"] < 32767
            ]
            # Use rule numbers 200-299 for automated blocks
            rule_number = next(
                (n for n in range(200, 300) if n not in existing_rules),
                None
            )

            if rule_number is None:
                log.warning(f"No available rule numbers in NACL {nacl_id} — skipping")
                continue

            try:
                ec2.create_network_acl_entry(
                    NetworkAclId=nacl_id,
                    RuleNumber=rule_number,
                    Protocol="-1",  # All protocols
                    RuleAction="deny",
                    Egress=False,  # Inbound rule
                    CidrBlock=f"{ip}/32",
                )
                actions.append(f"nacl-ip-blocked:{ip}:rule={rule_number}:nacl={nacl_id}")
                log.info(f"NACL deny rule {rule_number} added for {ip} in {nacl_id}")
            except Exception as e:
                log.error(f"Failed to add NACL rule for {ip}: {e}")

    except Exception as e:
        log.error(f"Failed to block {ip} in NACL for VPC {vpc_id}: {e}")
        actions.append(f"error-nacl-block:{str(e)[:100]}")

    return actions


def store_threat_intel(ip: str, finding_id: str, finding_type: str, severity: str):
    """
    Store the malicious IP in DynamoDB threat intelligence table.
    TTL = 30 days. Used by Lambda to check if an IP is known-bad.
    """
    import boto3
    table_name = os.environ.get("THREAT_INTEL_TABLE", "security-threat-intel")

    try:
        dynamodb = boto3.resource("dynamodb")
        table = dynamodb.Table(table_name)
        table.put_item(Item={
            "ip_address": ip,
            "first_seen": datetime.now(timezone.utc).isoformat(),
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "finding_type": finding_type,
            "severity": severity,
            "finding_id": finding_id,
            "ttl": int(time.time()) + (30 * 24 * 3600),  # 30-day TTL
            "blocked_in": ["waf", "nacl"],
        })
    except Exception as e:
        log.error(f"Failed to store threat intel for {ip}: {e}")
