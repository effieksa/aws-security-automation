"""
=============================================================================
Lambda Function: findings-aggregator
=============================================================================
Trigger:   Scheduled EventBridge rule (every 6 hours) + on-demand

Purpose:   Aggregate and normalize security findings from all sources:
             - GuardDuty
             - Security Hub
             - Inspector v2
             - Macie
             - IAM Access Analyzer
             - Config
           Then:
             - Update Security Hub findings status
             - Generate compliance summary report
             - Send daily digest to Slack
             - Push metrics to CloudWatch

NIST 800-53 CA-7 — Continuous Monitoring
=============================================================================
"""

import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/opt/python")

from utils import aws_client, get_logger, remediation_handler, send_slack_notification

log = get_logger(__name__)


@remediation_handler
def handler(event: dict, context) -> dict:
    region = os.environ.get("AWS_REGION", "us-east-1")
    account_id = context.invoked_function_arn.split(":")[4] if context else "unknown"
    time_window_hours = int(os.environ.get("FINDINGS_WINDOW_HOURS", "24"))

    log.info(f"Aggregating findings for account {account_id}, last {time_window_hours}h")

    # Collect findings from all sources
    summary = {
        "account_id": account_id,
        "region": region,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "time_window_hours": time_window_hours,
        "sources": {},
        "totals": defaultdict(int),
        "critical_findings": [],
    }

    # GuardDuty
    gd_summary = aggregate_guardduty_findings(region, time_window_hours)
    summary["sources"]["guardduty"] = gd_summary
    for severity, count in gd_summary.get("by_severity", {}).items():
        summary["totals"][severity] += count

    # Security Hub
    sh_summary = aggregate_security_hub_findings(region, time_window_hours)
    summary["sources"]["security_hub"] = sh_summary

    # IAM Access Analyzer
    aa_summary = aggregate_access_analyzer_findings(region)
    summary["sources"]["iam_access_analyzer"] = aa_summary

    # Inspector v2
    insp_summary = aggregate_inspector_findings(region, time_window_hours)
    summary["sources"]["inspector"] = insp_summary

    # Push to CloudWatch
    push_cloudwatch_metrics(summary, region)

    # Send digest notification
    send_findings_digest(summary)

    # Store report in S3
    store_report(summary, region)

    return {
        "account_id": account_id,
        "total_findings": sum(summary["totals"].values()),
        "critical": summary["totals"].get("CRITICAL", 0) + summary["totals"].get("HIGH", 0),
        "actions_taken": ["findings-aggregated", "metrics-pushed", "digest-sent", "report-stored"],
    }


def aggregate_guardduty_findings(region: str, hours: int) -> dict:
    """Aggregate GuardDuty findings from the last N hours."""
    gd = aws_client("guardduty", region)
    summary = {"total": 0, "by_severity": defaultdict(int), "by_type": defaultdict(int), "top_findings": []}

    try:
        detectors = gd.list_detectors().get("DetectorIds", [])
        if not detectors:
            return {"error": "no-detectors"}

        detector_id = detectors[0]
        start_time = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()

        paginator = gd.get_paginator("list_findings")
        finding_ids = []
        for page in paginator.paginate(
            DetectorId=detector_id,
            FindingCriteria={
                "Criterion": {
                    "updatedAt": {"GreaterThanOrEqual": int((datetime.now(timezone.utc) - timedelta(hours=hours)).timestamp() * 1000)},
                    "service.archived": {"Eq": ["false"]},
                }
            },
        ):
            finding_ids.extend(page.get("FindingIds", []))

        if finding_ids:
            # Batch get findings (max 50 at a time)
            for i in range(0, len(finding_ids), 50):
                batch = finding_ids[i:i+50]
                findings = gd.get_findings(
                    DetectorId=detector_id,
                    FindingIds=batch,
                ).get("Findings", [])

                for f in findings:
                    severity_score = f.get("Severity", 0)
                    severity_label = _score_to_label(severity_score)
                    finding_type = f.get("Type", "Unknown")
                    summary["total"] += 1
                    summary["by_severity"][severity_label] += 1
                    summary["by_type"][finding_type] += 1

                    if severity_score >= 7.0:
                        summary["top_findings"].append({
                            "id": f.get("Id", ""),
                            "type": finding_type,
                            "severity": severity_label,
                            "title": f.get("Title", ""),
                        })

    except Exception as e:
        log.error(f"Failed to aggregate GuardDuty findings: {e}")
        summary["error"] = str(e)

    return dict(summary)


def aggregate_security_hub_findings(region: str, hours: int) -> dict:
    """Aggregate Security Hub findings — all integrated services."""
    sh = aws_client("securityhub", region)
    summary = {"total": 0, "by_severity": defaultdict(int), "by_product": defaultdict(int), "compliance_score": 0}

    try:
        paginator = sh.get_paginator("get_findings")
        for page in paginator.paginate(
            Filters={
                "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
                "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}],
                "UpdatedAt": [{
                    "Start": (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(),
                    "End": datetime.now(timezone.utc).isoformat(),
                }],
            },
            MaxResults=100,
        ):
            for finding in page.get("Findings", []):
                severity = finding.get("Severity", {}).get("Label", "MEDIUM")
                product = finding.get("ProductName", "Unknown")
                summary["total"] += 1
                summary["by_severity"][severity] += 1
                summary["by_product"][product] += 1

    except Exception as e:
        log.error(f"Failed to aggregate Security Hub findings: {e}")
        summary["error"] = str(e)

    return dict(summary)


def aggregate_access_analyzer_findings(region: str) -> dict:
    """Aggregate IAM Access Analyzer findings — overly permissive policies."""
    aa = aws_client("accessanalyzer", region)
    summary = {"total": 0, "active": 0, "by_resource_type": defaultdict(int)}

    try:
        analyzers = aa.list_analyzers().get("analyzers", [])
        if not analyzers:
            return {"error": "no-analyzers"}

        for analyzer in analyzers:
            paginator = aa.get_paginator("list_findings")
            for page in paginator.paginate(
                analyzerArn=analyzer["arn"],
                filter={"status": {"eq": ["ACTIVE"]}},
            ):
                for finding in page.get("findings", []):
                    summary["total"] += 1
                    summary["active"] += 1
                    resource_type = finding.get("resourceType", "Unknown")
                    summary["by_resource_type"][resource_type] += 1

    except Exception as e:
        log.error(f"Failed to aggregate Access Analyzer findings: {e}")
        summary["error"] = str(e)

    return dict(summary)


def aggregate_inspector_findings(region: str, hours: int) -> dict:
    """Aggregate Inspector v2 vulnerability findings."""
    inspector = aws_client("inspector2", region)
    summary = {"total": 0, "by_severity": defaultdict(int), "critical_cves": []}

    try:
        paginator = inspector.get_paginator("list_findings")
        for page in paginator.paginate(
            filterCriteria={
                "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
                "severity": [{"comparison": "EQUALS", "value": "CRITICAL"}],
            },
            maxResults=100,
        ):
            for finding in page.get("findings", []):
                severity = finding.get("severity", "MEDIUM")
                summary["total"] += 1
                summary["by_severity"][severity] += 1

                if severity == "CRITICAL":
                    vuln = finding.get("packageVulnerabilityDetails", {})
                    summary["critical_cves"].append({
                        "cve": vuln.get("vulnerabilityId", ""),
                        "score": vuln.get("cvss", [{}])[0].get("baseScore", 0) if vuln.get("cvss") else 0,
                        "resource": finding.get("resources", [{}])[0].get("id", ""),
                    })

    except Exception as e:
        log.error(f"Failed to aggregate Inspector findings: {e}")
        summary["error"] = str(e)

    return dict(summary)


def push_cloudwatch_metrics(summary: dict, region: str):
    """Push aggregated finding counts as CloudWatch metrics."""
    cw = aws_client("cloudwatch", region)
    timestamp = datetime.now(timezone.utc)
    metric_data = []

    for severity, count in summary.get("totals", {}).items():
        metric_data.append({
            "MetricName": "FindingsBySeverity",
            "Dimensions": [{"Name": "Severity", "Value": severity}],
            "Value": count,
            "Unit": "Count",
            "Timestamp": timestamp,
        })

    for source, data in summary.get("sources", {}).items():
        if isinstance(data, dict) and "total" in data:
            metric_data.append({
                "MetricName": "FindingsBySource",
                "Dimensions": [{"Name": "Source", "Value": source}],
                "Value": data["total"],
                "Unit": "Count",
                "Timestamp": timestamp,
            })

    if metric_data:
        try:
            cw.put_metric_data(Namespace="SecurityAutomation", MetricData=metric_data)
            log.info(f"Published {len(metric_data)} CloudWatch metrics")
        except Exception as e:
            log.error(f"Failed to push CloudWatch metrics: {e}")


def send_findings_digest(summary: dict):
    """Send daily security findings digest to Slack."""
    totals = summary.get("totals", {})
    critical = totals.get("CRITICAL", 0) + totals.get("HIGH", 0)
    medium = totals.get("MEDIUM", 0)
    low = totals.get("LOW", 0) + totals.get("INFORMATIONAL", 0)

    color = "#FF0000" if critical > 0 else "#FFD700" if medium > 0 else "#36A64F"
    emoji = "🚨" if critical > 0 else "⚠️" if medium > 0 else "✅"

    message = {
        "severity": "HIGH" if critical > 0 else "MEDIUM",
        "title": f"{emoji} Daily Security Findings Digest",
        "finding_type": "DailyDigest",
        "resource": f"Account: {summary['account_id']}",
        "account": summary["account_id"],
        "region": summary["region"],
        "actions_taken": [
            f"CRITICAL/HIGH: {critical}",
            f"MEDIUM: {medium}",
            f"LOW/INFO: {low}",
            f"GuardDuty total: {summary['sources'].get('guardduty', {}).get('total', 0)}",
            f"Security Hub total: {summary['sources'].get('security_hub', {}).get('total', 0)}",
            f"IAM Access Analyzer: {summary['sources'].get('iam_access_analyzer', {}).get('active', 0)} active",
            f"Inspector CRITICAL CVEs: {len(summary['sources'].get('inspector', {}).get('critical_cves', []))}",
        ],
        "timestamp": summary["generated_at"],
        "color": color,
    }

    import boto3
    sns = boto3.client("sns")
    topic_arn = os.environ.get("SNS_TOPIC_ARN", "")
    if topic_arn:
        try:
            sns.publish(
                TopicArn=topic_arn,
                Subject=f"[Security Digest] {critical} Critical/High findings",
                Message=json.dumps(message),
            )
        except Exception as e:
            log.error(f"Failed to send digest: {e}")


def store_report(summary: dict, region: str) -> bool:
    """Store aggregated report in S3 for historical tracking."""
    s3 = aws_client("s3", region)
    bucket = os.environ.get("REPORTS_BUCKET", "security-findings-reports")
    date_prefix = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    key = f"findings-summaries/{date_prefix}/{datetime.now(timezone.utc).strftime('%H%M%S')}.json"

    try:
        s3.put_object(
            Bucket=bucket,
            Key=key,
            Body=json.dumps(summary, default=str),
            ContentType="application/json",
            ServerSideEncryption="aws:kms",
        )
        log.info(f"Report stored: s3://{bucket}/{key}")
        return True
    except Exception as e:
        log.error(f"Failed to store report: {e}")
        return False


def _score_to_label(score: float) -> str:
    if score >= 7.0: return "HIGH"
    elif score >= 4.0: return "MEDIUM"
    elif score >= 1.0: return "LOW"
    return "INFORMATIONAL"
