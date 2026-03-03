"""
=============================================================================
Shared pytest fixtures for AWS Security Automation tests
=============================================================================
"""

import os
import sys
from unittest.mock import MagicMock, patch

import pytest

# ─── Set environment variables before any imports ────────────────────────────
os.environ.setdefault("AWS_REGION", "us-east-1")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "test-key")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "test-secret")
os.environ.setdefault("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:security-alerts")
os.environ.setdefault("AUDIT_TABLE_NAME", "security-remediation-audit")
os.environ.setdefault("THREAT_INTEL_TABLE", "security-threat-intel")
os.environ.setdefault("REPORTS_BUCKET", "security-findings-reports")
os.environ.setdefault("WAF_IP_SET_ARN", "arn:aws:wafv2:us-east-1:123:regional/ipset/test/abc123")
os.environ.setdefault("KMS_KEY_ARN", "arn:aws:kms:us-east-1:123456789012:key/test-key-id")
os.environ.setdefault("AWS_ACCOUNT_ID", "123456789012")

# Add common layer to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "layers", "common"))


@pytest.fixture(autouse=True)
def mock_boto3_session():
    """Auto-mock boto3 to prevent accidental real AWS calls in unit tests."""
    with patch("boto3.client") as mock_client, patch("boto3.resource") as mock_resource:
        # Default mock clients
        mock_client.return_value = MagicMock()
        mock_resource.return_value = MagicMock()
        yield mock_client, mock_resource


@pytest.fixture
def lambda_context():
    """Mock Lambda context object."""
    context = MagicMock()
    context.function_name = "test-function"
    context.function_version = "$LATEST"
    context.invoked_function_arn = "arn:aws:lambda:us-east-1:123456789012:function:test-function"
    context.memory_limit_in_mb = 256
    context.aws_request_id = "test-request-id-001"
    context.log_group_name = "/aws/lambda/test-function"
    context.log_stream_name = "test-stream"
    context.get_remaining_time_in_millis = lambda: 30000
    return context


@pytest.fixture
def sample_guardduty_finding():
    """Complete GuardDuty finding structure for testing."""
    return {
        "source": "aws.guardduty",
        "detail-type": "GuardDuty Finding",
        "account": "123456789012",
        "region": "us-east-1",
        "detail": {
            "id": "test-finding-abc123",
            "type": "UnauthorizedAccess:EC2/SSHBruteForce",
            "severity": 8.0,
            "accountId": "123456789012",
            "region": "us-east-1",
            "title": "SSH brute force attack from 1.2.3.4",
            "description": "Multiple failed SSH login attempts detected.",
            "createdAt": "2024-01-15T10:30:00Z",
            "updatedAt": "2024-01-15T10:35:00Z",
            "resource": {
                "resourceType": "Instance",
                "instanceDetails": {
                    "instanceId": "i-0abc123def456",
                    "instanceType": "t3.medium",
                    "imageId": "ami-0abc12345678",
                    "networkInterfaces": [{
                        "vpcId": "vpc-0abc123",
                        "subnetId": "subnet-0abc123",
                        "privateIpAddress": "10.0.1.50",
                        "publicIp": "54.1.2.3",
                    }],
                    "tags": [
                        {"key": "Name", "value": "web-server-01"},
                        {"key": "Environment", "value": "prod"},
                    ],
                },
            },
            "service": {
                "action": {
                    "networkConnectionAction": {
                        "remoteIpDetails": {"ipAddressV4": "1.2.3.4"},
                        "remotePortDetails": {"port": 22},
                        "connectionDirection": "INBOUND",
                    }
                },
                "count": 150,
            },
        },
    }


@pytest.fixture
def sample_security_hub_finding():
    """Complete Security Hub finding structure for testing."""
    return {
        "source": "aws.securityhub",
        "detail-type": "Security Hub Findings - Imported",
        "detail": {
            "findings": [{
                "Id": "arn:aws:securityhub:us-east-1:123:finding/test-001",
                "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/securityhub",
                "ProductName": "Security Hub",
                "Types": ["Software and Configuration Checks/AWS Security Best Practices"],
                "Severity": {"Label": "HIGH", "Normalized": 70},
                "Title": "S3 bucket should have block public access settings enabled",
                "Description": "This control checks if S3 buckets have block public access enabled.",
                "AwsAccountId": "123456789012",
                "Region": "us-east-1",
                "RecordState": "ACTIVE",
                "WorkflowState": "NEW",
                "Resources": [{
                    "Type": "AwsS3Bucket",
                    "Id": "arn:aws:s3:::my-public-bucket",
                    "Region": "us-east-1",
                }],
                "Remediation": {
                    "Recommendation": {
                        "Text": "Enable S3 block public access",
                        "Url": "https://docs.aws.amazon.com/s3/index.html",
                    }
                },
            }]
        },
    }
