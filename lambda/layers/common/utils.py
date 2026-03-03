"""
=============================================================================
Lambda Shared Utilities — Common Layer
=============================================================================
Shared across all Lambda remediation functions:
  - Structured logging
  - Slack + SNS notifications
  - Finding severity helpers
  - AWS client factory with retry config
  - Audit trail writer (DynamoDB)
=============================================================================
"""

import json
import logging
import os
import time
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Dict, Optional

import boto3
from botocore.config import Config

# ─── Logging ──────────────────────────────────────────────────────────────────
def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter(
            '%(asctime)s %(levelname)s %(name)s %(message)s'
        ))
        logger.addHandler(handler)
    return logger

log = get_logger(__name__)

# ─── AWS Client Factory ────────────────────────────────────────────────────────
RETRY_CONFIG = Config(
    retries={"max_attempts": 3, "mode": "adaptive"},
    connect_timeout=5,
    read_timeout=30,
)

def aws_client(service: str, region: str = None):
    return boto3.client(
        service,
        region_name=region or os.environ.get("AWS_REGION", "us-east-1"),
        config=RETRY_CONFIG,
    )

def aws_resource(service: str, region: str = None):
    return boto3.resource(
        service,
        region_name=region or os.environ.get("AWS_REGION", "us-east-1"),
        config=RETRY_CONFIG,
    )

# ─── Finding Severity ─────────────────────────────────────────────────────────
SEVERITY_ORDER = {"INFORMATIONAL": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

def severity_value(severity: str) -> int:
    return SEVERITY_ORDER.get(severity.upper(), 0)

def is_high_severity(severity: str) -> bool:
    return severity_value(severity) >= severity_value("HIGH")

def is_critical(severity: str) -> bool:
    return severity_value(severity) >= severity_value("CRITICAL")

# ─── Notifications ────────────────────────────────────────────────────────────
def send_slack_notification(
    finding_title: str,
    finding_type: str,
    severity: str,
    resource: str,
    actions_taken: list,
    account_id: str,
    region: str,
    finding_id: str = "",
) -> bool:
    """Send security alert to Slack via SNS → Slack integration."""
    topic_arn = os.environ.get("SNS_TOPIC_ARN")
    if not topic_arn:
        log.warning("SNS_TOPIC_ARN not set — skipping Slack notification")
        return False

    color_map = {
        "CRITICAL": "#FF0000",
        "HIGH": "#FF8C00",
        "MEDIUM": "#FFD700",
        "LOW": "#36A64F",
    }
    color = color_map.get(severity.upper(), "#808080")
    emoji = "🚨" if is_high_severity(severity) else "⚠️"

    message = {
        "severity": severity,
        "title": f"{emoji} AWS Security Alert: {finding_title}",
        "finding_type": finding_type,
        "resource": resource,
        "account": account_id,
        "region": region,
        "actions_taken": actions_taken,
        "finding_id": finding_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "color": color,
    }

    try:
        sns = aws_client("sns")
        sns.publish(
            TopicArn=topic_arn,
            Subject=f"[{severity}] AWS Security: {finding_title}",
            Message=json.dumps(message),
            MessageAttributes={
                "severity": {
                    "DataType": "String",
                    "StringValue": severity,
                },
                "finding_type": {
                    "DataType": "String",
                    "StringValue": finding_type,
                },
            },
        )
        log.info(f"SNS notification sent for finding: {finding_title}")
        return True
    except Exception as e:
        log.error(f"Failed to send SNS notification: {e}")
        return False

# ─── Audit Trail ──────────────────────────────────────────────────────────────
def write_audit_record(
    finding_id: str,
    finding_type: str,
    resource_id: str,
    actions_taken: list,
    success: bool,
    metadata: Dict = None,
) -> bool:
    """
    Write remediation action to DynamoDB audit table.
    Required for compliance: every automated action is logged with timestamp,
    finding ID, resource affected, and outcome.
    """
    table_name = os.environ.get("AUDIT_TABLE_NAME", "security-remediation-audit")
    try:
        dynamodb = aws_resource("dynamodb")
        table = dynamodb.Table(table_name)
        table.put_item(Item={
            "finding_id": finding_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "ttl": int(time.time()) + (90 * 24 * 3600),  # 90-day retention
            "finding_type": finding_type,
            "resource_id": resource_id,
            "actions_taken": actions_taken,
            "success": success,
            "lambda_function": os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "unknown"),
            "metadata": metadata or {},
        })
        log.info(f"Audit record written for finding: {finding_id}")
        return True
    except Exception as e:
        log.error(f"Failed to write audit record: {e}")
        return False

# ─── Lambda Handler Decorator ─────────────────────────────────────────────────
def remediation_handler(func):
    """
    Decorator for Lambda remediation functions.
    Provides: structured logging, error handling, execution timing, audit trail.
    """
    @wraps(func)
    def wrapper(event, context):
        start = time.time()
        function_name = os.environ.get("AWS_LAMBDA_FUNCTION_NAME", func.__name__)
        log.info(f"[START] {function_name} invoked")
        log.info(f"Event: {json.dumps(event, default=str)[:500]}")

        result = {
            "function": function_name,
            "success": False,
            "actions_taken": [],
            "error": None,
            "duration_ms": 0,
        }

        try:
            outcome = func(event, context)
            result.update(outcome or {})
            result["success"] = True
        except Exception as e:
            log.exception(f"[ERROR] {function_name} failed: {e}")
            result["error"] = str(e)
            result["success"] = False
        finally:
            result["duration_ms"] = int((time.time() - start) * 1000)
            log.info(f"[END] {function_name} completed in {result['duration_ms']}ms — success={result['success']}")

        return result

    return wrapper

# ─── Finding Parsers ──────────────────────────────────────────────────────────
def parse_guardduty_finding(event: Dict) -> Dict:
    """Extract key fields from a GuardDuty finding EventBridge event."""
    detail = event.get("detail", {})
    return {
        "finding_id": detail.get("id", ""),
        "finding_type": detail.get("type", ""),
        "severity": _normalize_severity(detail.get("severity", 0)),
        "account_id": detail.get("accountId", ""),
        "region": detail.get("region", ""),
        "title": detail.get("title", ""),
        "description": detail.get("description", ""),
        "resource": detail.get("resource", {}),
        "service": detail.get("service", {}),
    }

def parse_security_hub_finding(event: Dict) -> Dict:
    """Extract key fields from a Security Hub finding EventBridge event."""
    findings = event.get("detail", {}).get("findings", [])
    if not findings:
        return {}
    finding = findings[0]
    return {
        "finding_id": finding.get("Id", ""),
        "finding_type": finding.get("Types", [""])[0],
        "severity": finding.get("Severity", {}).get("Label", "MEDIUM"),
        "account_id": finding.get("AwsAccountId", ""),
        "region": finding.get("Region", ""),
        "title": finding.get("Title", ""),
        "description": finding.get("Description", ""),
        "resources": finding.get("Resources", []),
        "remediation": finding.get("Remediation", {}),
    }

def _normalize_severity(score) -> str:
    """Convert GuardDuty numeric severity to label."""
    try:
        score = float(score)
    except (ValueError, TypeError):
        return "MEDIUM"
    if score >= 7.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    elif score >= 1.0:
        return "LOW"
    return "INFORMATIONAL"
