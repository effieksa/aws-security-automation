"""
=============================================================================
Tests: isolate-ec2 Lambda function
=============================================================================
"""

import json
import sys
from unittest.mock import MagicMock, patch, call

import pytest

sys.path.insert(0, "lambda/layers/common")
sys.path.insert(0, "lambda/functions/isolate-ec2")


# ─── Fixtures ────────────────────────────────────────────────────────────────

def make_guardduty_event(finding_type, severity=8.0, instance_id="i-0abc123"):
    return {
        "source": "aws.guardduty",
        "detail-type": "GuardDuty Finding",
        "detail": {
            "id": "test-finding-id-001",
            "type": finding_type,
            "severity": severity,
            "accountId": "123456789012",
            "region": "us-east-1",
            "title": f"Test finding: {finding_type}",
            "description": "Test description",
            "resource": {
                "resourceType": "Instance",
                "instanceDetails": {
                    "instanceId": instance_id,
                    "instanceType": "t3.medium",
                    "imageId": "ami-0abc12345",
                    "networkInterfaces": [
                        {"vpcId": "vpc-0abc123", "subnetId": "subnet-0abc123"}
                    ],
                },
            },
            "service": {"action": {}},
        },
    }


@pytest.fixture
def mock_ec2_client():
    client = MagicMock()
    # describe_instances response
    client.describe_instances.return_value = {
        "Reservations": [{
            "Instances": [{
                "InstanceId": "i-0abc123",
                "State": {"Name": "running"},
                "VpcId": "vpc-0abc123",
                "SecurityGroups": [{"GroupId": "sg-original"}],
                "BlockDeviceMappings": [
                    {"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": "vol-0abc123"}}
                ],
            }]
        }]
    }
    # describe_security_groups — quarantine SG exists
    client.describe_security_groups.return_value = {
        "SecurityGroups": [{"GroupId": "sg-quarantine-0abc"}]
    }
    client.modify_instance_attribute.return_value = {}
    client.create_tags.return_value = {}
    client.create_snapshot.return_value = {"SnapshotId": "snap-0abc123"}
    client.exceptions = MagicMock()
    client.exceptions.ClientError = Exception
    return client


@pytest.fixture
def mock_sns_client():
    client = MagicMock()
    client.publish.return_value = {"MessageId": "test-msg-id"}
    return client


@pytest.fixture
def mock_dynamodb_table():
    table = MagicMock()
    table.put_item.return_value = {}
    return table


# ─── Tests: handler routing ───────────────────────────────────────────────────

class TestHandlerRouting:

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_high_severity_triggers_isolation(self, mock_audit, mock_slack, mock_aws, mock_ec2_client):
        mock_aws.return_value = mock_ec2_client
        event = make_guardduty_event("UnauthorizedAccess:EC2/SSHBruteForce", severity=8.0)

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True
        assert result["instance_id"] == "i-0abc123"
        # Verify EC2 was modified
        mock_ec2_client.modify_instance_attribute.assert_called_once()

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_alert_only_finding_skips_isolation(self, mock_audit, mock_slack, mock_aws, mock_ec2_client):
        mock_aws.return_value = mock_ec2_client
        event = make_guardduty_event("Recon:EC2/Portscan", severity=3.0)

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True
        mock_ec2_client.modify_instance_attribute.assert_not_called()

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_missing_instance_id_returns_skip(self, mock_audit, mock_slack, mock_aws):
        event = make_guardduty_event("UnauthorizedAccess:EC2/SSHBruteForce")
        event["detail"]["resource"] = {"resourceType": "Instance", "instanceDetails": {}}

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True
        assert result.get("skipped") is True

    def test_unparseable_event_returns_skip(self):
        from handler import handler
        result = handler({}, MagicMock())
        assert result["success"] is True
        assert result.get("skipped") is True


# ─── Tests: isolate_instance ──────────────────────────────────────────────────

class TestIsolateInstance:

    @patch("handler.aws_client")
    def test_replaces_security_groups_with_quarantine(self, mock_aws, mock_ec2_client):
        mock_aws.return_value = mock_ec2_client

        from handler import isolate_instance
        actions = isolate_instance("i-0abc123", "us-east-1", "finding-001", "UnauthorizedAccess:EC2/SSHBruteForce")

        mock_ec2_client.modify_instance_attribute.assert_called_once_with(
            InstanceId="i-0abc123",
            Groups=["sg-quarantine-0abc"],
        )
        assert any("security-groups-replaced" in a for a in actions)

    @patch("handler.aws_client")
    def test_tags_instance_as_quarantined(self, mock_aws, mock_ec2_client):
        mock_aws.return_value = mock_ec2_client

        from handler import isolate_instance
        actions = isolate_instance("i-0abc123", "us-east-1", "finding-001", "CryptoCurrency:EC2/BitcoinTool.B")

        mock_ec2_client.create_tags.assert_called_once()
        call_kwargs = mock_ec2_client.create_tags.call_args[1]
        tag_keys = [t["Key"] for t in call_kwargs["Tags"]]
        assert "security:quarantined" in tag_keys
        assert "security:quarantine-reason" in tag_keys

    @patch("handler.aws_client")
    def test_creates_forensic_snapshot(self, mock_aws, mock_ec2_client):
        mock_aws.return_value = mock_ec2_client

        from handler import isolate_instance
        actions = isolate_instance("i-0abc123", "us-east-1", "finding-001", "Backdoor:EC2/C&CActivity.B!DNS")

        mock_ec2_client.create_snapshot.assert_called_once()
        assert any("forensic-snapshots-created" in a for a in actions)

    @patch("handler.aws_client")
    def test_skips_terminated_instance(self, mock_aws, mock_ec2_client):
        mock_ec2_client.describe_instances.return_value = {
            "Reservations": [{"Instances": [{"InstanceId": "i-0abc123", "State": {"Name": "terminated"}, "VpcId": "vpc-0abc123", "SecurityGroups": [], "BlockDeviceMappings": []}]}]
        }
        mock_aws.return_value = mock_ec2_client

        from handler import isolate_instance
        actions = isolate_instance("i-0abc123", "us-east-1", "finding-001", "UnauthorizedAccess:EC2/SSHBruteForce")

        mock_ec2_client.modify_instance_attribute.assert_not_called()
        assert any("terminated" in a for a in actions)


# ─── Tests: get_or_create_quarantine_sg ──────────────────────────────────────

class TestQuarantineSG:

    def test_returns_existing_sg(self, mock_ec2_client):
        from handler import get_or_create_quarantine_sg
        sg_id = get_or_create_quarantine_sg(mock_ec2_client, "vpc-0abc123", "us-east-1")
        assert sg_id == "sg-quarantine-0abc"
        mock_ec2_client.create_security_group.assert_not_called()

    def test_creates_sg_when_not_found(self, mock_ec2_client):
        mock_ec2_client.describe_security_groups.return_value = {"SecurityGroups": []}
        mock_ec2_client.create_security_group.return_value = {"GroupId": "sg-new-quarantine"}

        from handler import get_or_create_quarantine_sg
        sg_id = get_or_create_quarantine_sg(mock_ec2_client, "vpc-0abc123", "us-east-1")

        assert sg_id == "sg-new-quarantine"
        mock_ec2_client.create_security_group.assert_called_once()
        # Verify outbound rule is removed
        mock_ec2_client.revoke_security_group_egress.assert_called_once()

    def test_quarantine_sg_has_correct_description(self, mock_ec2_client):
        mock_ec2_client.describe_security_groups.return_value = {"SecurityGroups": []}
        mock_ec2_client.create_security_group.return_value = {"GroupId": "sg-new"}

        from handler import get_or_create_quarantine_sg
        get_or_create_quarantine_sg(mock_ec2_client, "vpc-0abc123", "us-east-1")

        call_kwargs = mock_ec2_client.create_security_group.call_args[1]
        assert "QUARANTINE" in call_kwargs["Description"].upper()
        assert "NO TRAFFIC" in call_kwargs["Description"].upper()


# ─── Tests: forensic snapshots ───────────────────────────────────────────────

class TestForensicSnapshots:

    def test_snapshots_all_volumes(self, mock_ec2_client):
        instance = {
            "InstanceId": "i-0abc123",
            "BlockDeviceMappings": [
                {"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": "vol-001"}},
                {"DeviceName": "/dev/xvdb", "Ebs": {"VolumeId": "vol-002"}},
            ],
        }
        mock_ec2_client.create_snapshot.return_value = {"SnapshotId": "snap-xyz"}

        from handler import create_forensic_snapshots
        snapshot_ids = create_forensic_snapshots(mock_ec2_client, instance, "finding-001", "us-east-1")

        assert mock_ec2_client.create_snapshot.call_count == 2
        assert len(snapshot_ids) == 2

    def test_handles_snapshot_failure_gracefully(self, mock_ec2_client):
        mock_ec2_client.create_snapshot.side_effect = Exception("Snapshot failed")
        instance = {
            "InstanceId": "i-0abc123",
            "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": "vol-001"}}],
        }

        from handler import create_forensic_snapshots
        snapshot_ids = create_forensic_snapshots(mock_ec2_client, instance, "finding-001", "us-east-1")

        assert snapshot_ids == []  # No crash — graceful failure

    def test_skips_mappings_without_ebs(self, mock_ec2_client):
        instance = {
            "InstanceId": "i-0abc123",
            "BlockDeviceMappings": [{"DeviceName": "/dev/xvda"}],  # No Ebs key
        }

        from handler import create_forensic_snapshots
        snapshot_ids = create_forensic_snapshots(mock_ec2_client, instance, "finding-001", "us-east-1")

        mock_ec2_client.create_snapshot.assert_not_called()
        assert snapshot_ids == []
