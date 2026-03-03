"""
=============================================================================
Tests: revoke-iam-keys Lambda function
=============================================================================
"""

import json
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, "lambda/layers/common")
sys.path.insert(0, "lambda/functions/revoke-iam-keys")


def make_iam_event(finding_type, severity=8.0, user_name="compromised-user", key_id="AKIAIOSFODNN7EXAMPLE"):
    return {
        "source": "aws.guardduty",
        "detail-type": "GuardDuty Finding",
        "detail": {
            "id": "iam-finding-001",
            "type": finding_type,
            "severity": severity,
            "accountId": "123456789012",
            "region": "us-east-1",
            "title": f"IAM finding: {finding_type}",
            "description": "Test IAM finding",
            "resource": {
                "resourceType": "AccessKey",
                "accessKeyDetails": {
                    "userName": user_name,
                    "accessKeyId": key_id,
                    "principalType": "IAMUser",
                    "userType": "IAMUser",
                },
            },
            "service": {"action": {}},
        },
    }


@pytest.fixture
def mock_iam_client():
    client = MagicMock()
    client.update_access_key.return_value = {}
    client.put_user_policy.return_value = {}
    client.tag_user.return_value = {}
    client.update_login_profile.return_value = {}
    client.exceptions = MagicMock()
    client.exceptions.NoSuchEntityException = type("NoSuchEntityException", (Exception,), {})
    return client


class TestRevokeCredentials:

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_disables_access_key(self, mock_audit, mock_slack, mock_aws, mock_iam_client):
        mock_aws.return_value = mock_iam_client
        event = make_iam_event("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration")

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True
        mock_iam_client.update_access_key.assert_called_once_with(
            UserName="compromised-user",
            AccessKeyId="AKIAIOSFODNN7EXAMPLE",
            Status="Inactive",
        )

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_attaches_explicit_deny_policy(self, mock_audit, mock_slack, mock_aws, mock_iam_client):
        mock_aws.return_value = mock_iam_client
        event = make_iam_event("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration")

        from handler import handler
        result = handler(event, MagicMock())

        mock_iam_client.put_user_policy.assert_called_once()
        call_kwargs = mock_iam_client.put_user_policy.call_args[1]
        assert call_kwargs["UserName"] == "compromised-user"
        policy = json.loads(call_kwargs["PolicyDocument"])
        # Verify it's a deny-all policy
        assert policy["Statement"][0]["Effect"] == "Deny"
        assert policy["Statement"][0]["Action"] == "*"

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_tags_user_as_quarantined(self, mock_audit, mock_slack, mock_aws, mock_iam_client):
        mock_aws.return_value = mock_iam_client
        event = make_iam_event("UnauthorizedAccess:IAMUser/TorIPCaller")

        from handler import handler
        result = handler(event, MagicMock())

        mock_iam_client.tag_user.assert_called_once()
        call_kwargs = mock_iam_client.tag_user.call_args[1]
        tag_keys = [t["Key"] for t in call_kwargs["Tags"]]
        assert "security:quarantined" in tag_keys

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_invalidates_console_session(self, mock_audit, mock_slack, mock_aws, mock_iam_client):
        mock_aws.return_value = mock_iam_client
        event = make_iam_event("Impact:IAMUser/AnomalousBehavior")

        from handler import handler
        handler(event, MagicMock())

        mock_iam_client.update_login_profile.assert_called_once_with(
            UserName="compromised-user",
            PasswordResetRequired=True,
        )

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_no_console_profile_does_not_crash(self, mock_audit, mock_slack, mock_aws, mock_iam_client):
        """User with no console login profile should not cause a failure."""
        mock_iam_client.update_login_profile.side_effect = mock_iam_client.exceptions.NoSuchEntityException("no profile")
        mock_aws.return_value = mock_iam_client
        event = make_iam_event("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration")

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True  # No crash

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_root_usage_cannot_be_auto_remediated(self, mock_audit, mock_slack, mock_aws, mock_iam_client):
        mock_aws.return_value = mock_iam_client
        event = make_iam_event("Policy:IAMUser/RootCredentialUsage", user_name="root")

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True
        # Cannot disable root — key should NOT be disabled
        mock_iam_client.update_access_key.assert_not_called()
        actions = result.get("actions_taken", [])
        assert any("manual-investigation-required" in a for a in actions)

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_cloudtrail_disabled_triggers_re_enable(self, mock_audit, mock_slack, mock_aws):
        cloudtrail_mock = MagicMock()
        cloudtrail_mock.list_trails.return_value = {"Trails": [{"TrailARN": "arn:aws:cloudtrail:us-east-1:123:trail/main"}]}
        cloudtrail_mock.get_trail_status.return_value = {"IsLogging": False}
        cloudtrail_mock.start_logging.return_value = {}
        mock_aws.return_value = cloudtrail_mock

        event = make_iam_event("Stealth:IAMUser/CloudTrailLoggingDisabled")

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True
        cloudtrail_mock.start_logging.assert_called_once()

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_event_without_principal_returns_gracefully(self, mock_audit, mock_slack, mock_aws):
        event = make_iam_event("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration",
                               user_name="", key_id="")

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True

    @patch("handler.aws_client")
    @patch("handler.send_slack_notification", return_value=True)
    @patch("handler.write_audit_record", return_value=True)
    def test_assumed_role_revokes_sessions(self, mock_audit, mock_slack, mock_aws, mock_iam_client):
        mock_aws.return_value = mock_iam_client
        event = make_iam_event("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration")
        event["detail"]["resource"]["accessKeyDetails"]["principalType"] = "AssumedRole"
        event["detail"]["resource"]["accessKeyDetails"]["userName"] = "AWSReservedSSO_Admin/session-id"

        from handler import handler
        result = handler(event, MagicMock())

        assert result["success"] is True
        mock_iam_client.put_role_policy.assert_called_once()
