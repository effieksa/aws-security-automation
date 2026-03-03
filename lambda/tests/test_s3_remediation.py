"""
=============================================================================
Tests: block-ip and s3-remediation Lambda functions
=============================================================================
"""

import json
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, "lambda/layers/common")


# ─────────────────────────────────────────────────────────────────────────────
# block-ip tests
# ─────────────────────────────────────────────────────────────────────────────
sys.path.insert(0, "lambda/functions/block-ip")


def make_port_probe_event(remote_ip="1.2.3.4", finding_type="Recon:EC2/PortProbing"):
    return {
        "source": "aws.guardduty",
        "detail": {
            "id": "ip-finding-001",
            "type": finding_type,
            "severity": 5.0,
            "accountId": "123456789012",
            "region": "us-east-1",
            "title": f"Port probe from {remote_ip}",
            "description": "Test",
            "resource": {
                "instanceDetails": {
                    "networkInterfaces": [{"vpcId": "vpc-0abc123"}]
                }
            },
            "service": {
                "action": {
                    "portProbeAction": {
                        "portProbeDetails": [{
                            "remoteIpDetails": {"ipAddressV4": remote_ip}
                        }]
                    }
                }
            },
        },
    }


@pytest.fixture
def mock_wafv2_client():
    client = MagicMock()
    client.get_ip_set.return_value = {
        "IPSet": {"Addresses": ["5.5.5.5/32"]},
        "LockToken": "test-lock-token",
    }
    client.update_ip_set.return_value = {}
    return client


@pytest.fixture
def mock_ec2_nacl_client():
    client = MagicMock()
    client.describe_network_acls.return_value = {
        "NetworkAcls": [{
            "NetworkAclId": "acl-0abc123",
            "IsDefault": True,
            "Entries": [{"RuleNumber": 100, "Egress": False}],
        }]
    }
    client.create_network_acl_entry.return_value = {}
    return client


class TestBlockIP:

    def test_is_private_ip_returns_true_for_rfc1918(self):
        from handler import is_private_ip
        assert is_private_ip("10.0.0.1") is True
        assert is_private_ip("172.16.5.10") is True
        assert is_private_ip("192.168.1.1") is True
        assert is_private_ip("127.0.0.1") is True

    def test_is_private_ip_returns_false_for_public(self):
        from handler import is_private_ip
        assert is_private_ip("1.2.3.4") is False
        assert is_private_ip("8.8.8.8") is False
        assert is_private_ip("203.0.113.5") is False

    def test_private_ip_skips_block(self):
        from handler import handler
        event = make_port_probe_event(remote_ip="10.0.0.5")
        result = handler(event, MagicMock())
        assert result["success"] is True
        assert any("private-ip" in a for a in result.get("actions_taken", []))

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    @patch("handler.store_threat_intel")
    def test_public_ip_added_to_waf(self, mock_ti, mock_audit, mock_slack, mock_aws, mock_wafv2_client):
        import os
        os.environ["WAF_IP_SET_ARN"] = "arn:aws:wafv2:us-east-1:123:regional/ipset/test/abc123"
        mock_aws.return_value = mock_wafv2_client
        event = make_port_probe_event(remote_ip="1.2.3.4")

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True
        mock_wafv2_client.update_ip_set.assert_called_once()
        updated_addresses = mock_wafv2_client.update_ip_set.call_args[1]["Addresses"]
        assert "1.2.3.4/32" in updated_addresses

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    @patch("handler.store_threat_intel")
    def test_already_blocked_ip_not_duplicated(self, mock_ti, mock_audit, mock_slack, mock_aws, mock_wafv2_client):
        import os
        os.environ["WAF_IP_SET_ARN"] = "arn:aws:wafv2:us-east-1:123:regional/ipset/test/abc123"
        # IP already in the set
        mock_wafv2_client.get_ip_set.return_value = {
            "IPSet": {"Addresses": ["1.2.3.4/32"]},
            "LockToken": "test-lock-token",
        }
        mock_aws.return_value = mock_wafv2_client
        event = make_port_probe_event(remote_ip="1.2.3.4")

        from handler import handler
        result = handler(event, MagicMock())

        # Should not update (already there)
        mock_wafv2_client.update_ip_set.assert_not_called()
        assert any("already-blocked" in a for a in result.get("actions_taken", []))

    def test_extract_remote_ip_from_network_connection(self):
        from handler import extract_remote_ip
        action = {
            "networkConnectionAction": {
                "remoteIpDetails": {"ipAddressV4": "9.9.9.9"}
            }
        }
        assert extract_remote_ip(action) == "9.9.9.9"

    def test_extract_remote_ip_from_port_probe(self):
        from handler import extract_remote_ip
        action = {
            "portProbeAction": {
                "portProbeDetails": [
                    {"remoteIpDetails": {"ipAddressV4": "8.8.4.4"}}
                ]
            }
        }
        assert extract_remote_ip(action) == "8.8.4.4"

    def test_extract_remote_ip_returns_empty_when_missing(self):
        from handler import extract_remote_ip
        assert extract_remote_ip({}) == ""


# ─────────────────────────────────────────────────────────────────────────────
# s3-remediation tests
# ─────────────────────────────────────────────────────────────────────────────
sys.path.insert(0, "lambda/functions/s3-remediation")


def make_macie_event(bucket_name="sensitive-bucket", finding_type="SensitiveData:S3Object/Personal"):
    return {
        "source": "aws.macie2",
        "region": "us-east-1",
        "account": "123456789012",
        "detail": {
            "id": "macie-finding-001",
            "type": finding_type,
            "severity": {"description": "HIGH"},
            "resourcesAffected": {
                "s3Bucket": {
                    "name": bucket_name,
                    "arn": f"arn:aws:s3:::{bucket_name}",
                    "publicAccess": {"effectivePermission": "PUBLIC"},
                    "defaultServerSideEncryption": {"type": "NONE"},
                }
            },
        },
    }


@pytest.fixture
def mock_s3_client():
    client = MagicMock()
    client.put_public_access_block.return_value = {}
    client.put_bucket_encryption.return_value = {}
    client.put_bucket_versioning.return_value = {}
    client.put_bucket_logging.return_value = {}
    client.put_bucket_policy.return_value = {}
    return client


class TestS3Remediation:

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_blocks_public_access_on_macie_finding(self, mock_audit, mock_slack, mock_aws, mock_s3_client):
        mock_aws.return_value = mock_s3_client
        event = make_macie_event()

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True
        mock_s3_client.put_public_access_block.assert_called_once()
        call_kwargs = mock_s3_client.put_public_access_block.call_args[1]
        config = call_kwargs["PublicAccessBlockConfiguration"]
        assert config["BlockPublicAcls"] is True
        assert config["BlockPublicPolicy"] is True
        assert config["RestrictPublicBuckets"] is True

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_enables_encryption_when_not_encrypted(self, mock_audit, mock_slack, mock_aws, mock_s3_client):
        mock_aws.return_value = mock_s3_client
        event = make_macie_event()

        from handler import handler
        result = handler(event, MagicMock())

        mock_s3_client.put_bucket_encryption.assert_called_once()
        call_kwargs = mock_s3_client.put_bucket_encryption.call_args[1]
        rules = call_kwargs["ServerSideEncryptionConfiguration"]["Rules"]
        assert rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "aws:kms"

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_applies_restrictive_policy_for_pii_findings(self, mock_audit, mock_slack, mock_aws, mock_s3_client):
        mock_aws.return_value = mock_s3_client
        event = make_macie_event(finding_type="SensitiveData:S3Object/Personal")

        from handler import handler
        result = handler(event, MagicMock())

        mock_s3_client.put_bucket_policy.assert_called_once()
        call_kwargs = mock_s3_client.put_bucket_policy.call_args[1]
        policy = json.loads(call_kwargs["Policy"])
        sids = [s["Sid"] for s in policy["Statement"]]
        assert "DenyNonHTTPS" in sids

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_skips_encryption_when_already_encrypted(self, mock_audit, mock_slack, mock_aws, mock_s3_client):
        mock_aws.return_value = mock_s3_client
        event = make_macie_event()
        event["detail"]["resourcesAffected"]["s3Bucket"]["defaultServerSideEncryption"] = {"type": "aws:kms"}

        from handler import handler
        result = handler(event, MagicMock())

        mock_s3_client.put_bucket_encryption.assert_not_called()

    def test_block_public_access_handles_api_error(self):
        s3_mock = MagicMock()
        s3_mock.put_public_access_block.side_effect = Exception("Access Denied")

        import importlib
        import handler as s3_handler
        importlib.reload(s3_handler)

        with patch("handler.aws_client", return_value=s3_mock):
            from handler import block_s3_public_access
            actions = block_s3_public_access("test-bucket", "us-east-1")

        assert any("error" in a for a in actions)

    def test_extract_s3_bucket_from_resources(self):
        from handler import extract_s3_bucket
        resources = [
            {"Type": "AwsS3Bucket", "Id": "arn:aws:s3:::my-test-bucket"}
        ]
        assert extract_s3_bucket(resources) == "my-test-bucket"

    def test_extract_s3_bucket_returns_empty_when_not_found(self):
        from handler import extract_s3_bucket
        assert extract_s3_bucket([]) == ""
        assert extract_s3_bucket([{"Type": "AwsEC2Instance", "Id": "i-abc"}]) == ""
