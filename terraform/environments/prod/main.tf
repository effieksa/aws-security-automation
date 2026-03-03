# =============================================================================
# Terraform — AWS Security Automation Platform
#
# Provisions all security services and automation infrastructure:
#   - GuardDuty (threat detection)
#   - Security Hub (finding aggregation)
#   - AWS Config (compliance monitoring)
#   - Inspector v2 (vulnerability scanning)
#   - Macie (S3 sensitive data discovery)
#   - IAM Access Analyzer
#   - CloudTrail (audit logging)
#   - EventBridge rules (finding routing)
#   - Lambda functions (automated remediation)
#   - SNS (alert notifications)
#   - DynamoDB (audit trail + threat intel)
#   - WAFv2 IP set (malicious IP blocking)
#   - KMS keys (encryption)
#   - S3 buckets (findings reports, CloudTrail logs)
# =============================================================================

terraform {
  required_version = ">= 1.7.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.40" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
  }
  backend "s3" {
    bucket         = "enterprise-security-tfstate"
    key            = "security-automation/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    dynamodb_table = "enterprise-security-tflock"
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Project     = "aws-security-automation"
      Environment = var.environment
      ManagedBy   = "terraform"
      Owner       = "security-team"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.name
  name_prefix = "security-auto-${var.environment}"
}

# =============================================================================
# KMS Keys
# =============================================================================
resource "aws_kms_key" "security" {
  description             = "Security automation encryption key"
  deletion_window_in_days = 7
  enable_key_rotation     = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "Enable IAM User Permissions"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid    = "Allow CloudTrail to encrypt logs"
        Effect = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action   = ["kms:GenerateDataKey*", "kms:DescribeKey"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_kms_alias" "security" {
  name          = "alias/${local.name_prefix}"
  target_key_id = aws_kms_key.security.key_id
}

# =============================================================================
# S3 Buckets
# =============================================================================
resource "aws_s3_bucket" "cloudtrail_logs" {
  bucket        = "${local.name_prefix}-cloudtrail-${local.account_id}"
  force_destroy = var.environment != "prod"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.security.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket                  = aws_s3_bucket.cloudtrail_logs.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail_logs.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket" "findings_reports" {
  bucket        = "${local.name_prefix}-findings-${local.account_id}"
  force_destroy = var.environment != "prod"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "findings" {
  bucket = aws_s3_bucket.findings_reports.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.security.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "findings" {
  bucket                  = aws_s3_bucket.findings_reports.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "findings" {
  bucket = aws_s3_bucket.findings_reports.id
  rule {
    id     = "archive-old-reports"
    status = "Enabled"
    transition {
      days          = 90
      storage_class = "GLACIER"
    }
    expiration { days = 365 }
  }
}

# =============================================================================
# CloudTrail
# =============================================================================
resource "aws_cloudtrail" "main" {
  name                          = "${local.name_prefix}-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail_logs.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.security.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["arn:aws:s3:::"]
    }

    data_resource {
      type   = "AWS::Lambda::Function"
      values = ["arn:aws:lambda"]
    }
  }

  cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.cloudtrail_cw.arn
}

resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/aws/cloudtrail/${local.name_prefix}"
  retention_in_days = 90
  kms_key_id        = aws_kms_key.security.arn
}

# =============================================================================
# GuardDuty
# =============================================================================
resource "aws_guardduty_detector" "main" {
  enable = true

  datasources {
    s3_logs { enable = true }
    kubernetes {
      audit_logs { enable = true }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes { enable = true }
      }
    }
  }
}

# =============================================================================
# Security Hub
# =============================================================================
resource "aws_securityhub_account" "main" {}

resource "aws_securityhub_standards_subscription" "cis" {
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.4.0"
}

resource "aws_securityhub_standards_subscription" "aws_foundational" {
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:aws:securityhub:${local.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
}

resource "aws_securityhub_standards_subscription" "pci_dss" {
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:aws:securityhub:${local.region}::standards/pci-dss/v/3.2.1"
}

resource "aws_securityhub_product_subscription" "guardduty" {
  depends_on  = [aws_securityhub_account.main]
  product_arn = "arn:aws:securityhub:${local.region}::product/aws/guardduty"
}

resource "aws_securityhub_product_subscription" "inspector" {
  depends_on  = [aws_securityhub_account.main]
  product_arn = "arn:aws:securityhub:${local.region}::product/aws/inspector"
}

resource "aws_securityhub_product_subscription" "macie" {
  depends_on  = [aws_securityhub_account.main]
  product_arn = "arn:aws:securityhub:${local.region}::product/aws/macie"
}

# =============================================================================
# Inspector v2
# =============================================================================
resource "aws_inspector2_enabler" "main" {
  account_ids    = [local.account_id]
  resource_types = ["EC2", "ECR", "LAMBDA"]
}

# =============================================================================
# Macie
# =============================================================================
resource "aws_macie2_account" "main" {
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  status                       = "ENABLED"
}

resource "aws_macie2_classification_job" "s3_scan" {
  depends_on  = [aws_macie2_account.main]
  job_type    = "SCHEDULED"
  name        = "${local.name_prefix}-s3-scan"
  description = "Scan S3 buckets for sensitive data (PII, credentials, financial data)"

  schedule_frequency {
    weekly_schedule = "MONDAY"
  }

  s3_job_definition {
    bucket_definitions {
      account_id = local.account_id
      buckets    = ["arn:aws:s3:::*"]
    }
  }
}

# =============================================================================
# IAM Access Analyzer
# =============================================================================
resource "aws_accessanalyzer_analyzer" "main" {
  analyzer_name = "${local.name_prefix}-analyzer"
  type          = "ACCOUNT"
}

# =============================================================================
# AWS Config
# =============================================================================
resource "aws_config_configuration_recorder" "main" {
  name     = "${local.name_prefix}-recorder"
  role_arn = aws_iam_role.config.arn
  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "${local.name_prefix}-delivery"
  s3_bucket_name = aws_s3_bucket.cloudtrail_logs.id
  sns_topic_arn  = aws_sns_topic.security_alerts.arn
  depends_on     = [aws_config_configuration_recorder.main]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

# Config Rules
resource "aws_config_config_rule" "s3_public_access" {
  name = "s3-bucket-public-access-prohibited"
  source {
    owner             = "AWS"
    source_identifier = "S3_BUCKET_PUBLIC_ACCESS_PROHIBITED"
  }
  depends_on = [aws_config_configuration_recorder.main]
}

resource "aws_config_config_rule" "s3_encryption" {
  name = "s3-bucket-server-side-encryption-enabled"
  source {
    owner             = "AWS"
    source_identifier = "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"
  }
  depends_on = [aws_config_configuration_recorder.main]
}

resource "aws_config_config_rule" "root_mfa" {
  name = "root-account-mfa-enabled"
  source {
    owner             = "AWS"
    source_identifier = "ROOT_ACCOUNT_MFA_ENABLED"
  }
  depends_on = [aws_config_configuration_recorder.main]
}

resource "aws_config_config_rule" "iam_password_policy" {
  name = "iam-password-policy"
  source {
    owner             = "AWS"
    source_identifier = "IAM_PASSWORD_POLICY"
  }
  input_parameters = jsonencode({
    RequireUppercaseCharacters = "true"
    RequireLowercaseCharacters = "true"
    RequireSymbols             = "true"
    RequireNumbers             = "true"
    MinimumPasswordLength      = "14"
    PasswordReusePrevention    = "24"
    MaxPasswordAge             = "90"
  })
  depends_on = [aws_config_configuration_recorder.main]
}

resource "aws_config_config_rule" "cloudtrail_enabled" {
  name = "cloud-trail-enabled"
  source {
    owner             = "AWS"
    source_identifier = "CLOUD_TRAIL_ENABLED"
  }
  depends_on = [aws_config_configuration_recorder.main]
}

# =============================================================================
# SNS Topic
# =============================================================================
resource "aws_sns_topic" "security_alerts" {
  name              = "${local.name_prefix}-alerts"
  kms_master_key_id = aws_kms_key.security.id
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# =============================================================================
# DynamoDB Tables
# =============================================================================
resource "aws_dynamodb_table" "audit_trail" {
  name           = "security-remediation-audit"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "finding_id"
  range_key      = "timestamp"
  ttl {
    attribute_name = "ttl"
    enabled        = true
  }
  attribute {
    name = "finding_id"
    type = "S"
  }
  attribute {
    name = "timestamp"
    type = "S"
  }
  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.security.arn
  }
  point_in_time_recovery { enabled = true }
}

resource "aws_dynamodb_table" "threat_intel" {
  name           = "security-threat-intel"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "ip_address"
  ttl {
    attribute_name = "ttl"
    enabled        = true
  }
  attribute {
    name = "ip_address"
    type = "S"
  }
  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.security.arn
  }
}

# =============================================================================
# WAFv2 IP Set (for malicious IP blocking)
# =============================================================================
resource "aws_wafv2_ip_set" "blocked_ips" {
  name               = "${local.name_prefix}-blocked-ips"
  description        = "Malicious IPs blocked by automated security response"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = []
}

# =============================================================================
# Lambda Functions
# =============================================================================

# Lambda execution role
resource "aws_iam_role" "lambda_security" {
  name = "${local.name_prefix}-lambda-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "lambda_security" {
  name = "${local.name_prefix}-lambda-policy"
  role = aws_iam_role.lambda_security.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EC2Remediation"
        Effect = "Allow"
        Action = [
          "ec2:DescribeInstances",
          "ec2:DescribeSecurityGroups",
          "ec2:DescribeNetworkAcls",
          "ec2:CreateSecurityGroup",
          "ec2:ModifyInstanceAttribute",
          "ec2:CreateTags",
          "ec2:CreateSnapshot",
          "ec2:RevokeSecurityGroupEgress",
          "ec2:CreateNetworkAclEntry",
        ]
        Resource = "*"
      },
      {
        Sid    = "IAMRemediation"
        Effect = "Allow"
        Action = [
          "iam:UpdateAccessKey",
          "iam:PutUserPolicy",
          "iam:TagUser",
          "iam:UpdateLoginProfile",
          "iam:PutRolePolicy",
          "iam:ListAccessKeys",
        ]
        Resource = "*"
      },
      {
        Sid    = "S3Remediation"
        Effect = "Allow"
        Action = [
          "s3:PutBucketPublicAccessBlock",
          "s3:PutEncryptionConfiguration",
          "s3:PutBucketVersioning",
          "s3:PutBucketLogging",
          "s3:PutBucketPolicy",
          "s3:PutObject",
        ]
        Resource = "*"
      },
      {
        Sid    = "WAFRemediation"
        Effect = "Allow"
        Action = ["wafv2:GetIPSet", "wafv2:UpdateIPSet"]
        Resource = aws_wafv2_ip_set.blocked_ips.arn
      },
      {
        Sid    = "SNSPublish"
        Effect = "Allow"
        Action = "sns:Publish"
        Resource = aws_sns_topic.security_alerts.arn
      },
      {
        Sid    = "DynamoDB"
        Effect = "Allow"
        Action = ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem"]
        Resource = [
          aws_dynamodb_table.audit_trail.arn,
          aws_dynamodb_table.threat_intel.arn,
        ]
      },
      {
        Sid    = "CloudWatch"
        Effect = "Allow"
        Action = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "cloudwatch:PutMetricData"]
        Resource = "*"
      },
      {
        Sid    = "GuardDutyRead"
        Effect = "Allow"
        Action = ["guardduty:GetFindings", "guardduty:ListFindings", "guardduty:ListDetectors"]
        Resource = "*"
      },
      {
        Sid    = "SecurityHubRead"
        Effect = "Allow"
        Action = ["securityhub:GetFindings", "securityhub:BatchUpdateFindings"]
        Resource = "*"
      },
      {
        Sid    = "InspectorRead"
        Effect = "Allow"
        Action = ["inspector2:ListFindings"]
        Resource = "*"
      },
      {
        Sid    = "AccessAnalyzerRead"
        Effect = "Allow"
        Action = ["access-analyzer:ListFindings", "access-analyzer:ListAnalyzers"]
        Resource = "*"
      },
      {
        Sid    = "KMSDecrypt"
        Effect = "Allow"
        Action = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = aws_kms_key.security.arn
      },
      {
        Sid    = "CloudTrailReEnable"
        Effect = "Allow"
        Action = ["cloudtrail:StartLogging", "cloudtrail:ListTrails", "cloudtrail:GetTrailStatus"]
        Resource = "*"
      },
      {
        Sid    = "ReportsS3"
        Effect = "Allow"
        Action = ["s3:PutObject"]
        Resource = "${aws_s3_bucket.findings_reports.arn}/*"
      },
    ]
  })
}

# Package and deploy each Lambda function
locals {
  lambda_functions = {
    "isolate-ec2"          = { timeout = 60,  memory = 256 }
    "revoke-iam-keys"      = { timeout = 60,  memory = 256 }
    "block-ip"             = { timeout = 60,  memory = 256 }
    "s3-remediation"       = { timeout = 120, memory = 256 }
    "findings-aggregator"  = { timeout = 300, memory = 512 }
  }
}

data "archive_file" "lambda_zip" {
  for_each    = local.lambda_functions
  type        = "zip"
  source_dir  = "${path.module}/../../lambda/functions/${each.key}"
  output_path = "${path.module}/../../lambda/dist/${each.key}.zip"
}

data "archive_file" "common_layer" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambda/layers/common"
  output_path = "${path.module}/../../lambda/dist/common-layer.zip"
}

resource "aws_lambda_layer_version" "common" {
  layer_name          = "${local.name_prefix}-common"
  filename            = data.archive_file.common_layer.output_path
  source_code_hash    = data.archive_file.common_layer.output_base64sha256
  compatible_runtimes = ["python3.12"]
  description         = "Shared utilities: logging, SNS notifications, AWS clients, audit trail"
}

resource "aws_lambda_function" "security" {
  for_each = local.lambda_functions

  function_name = "${local.name_prefix}-${each.key}"
  role          = aws_iam_role.lambda_security.arn
  handler       = "handler.handler"
  runtime       = "python3.12"
  timeout       = each.value.timeout
  memory_size   = each.value.memory
  filename      = data.archive_file.lambda_zip[each.key].output_path
  source_code_hash = data.archive_file.lambda_zip[each.key].output_base64sha256
  layers        = [aws_lambda_layer_version.common.arn]

  environment {
    variables = {
      SNS_TOPIC_ARN       = aws_sns_topic.security_alerts.arn
      AUDIT_TABLE_NAME    = aws_dynamodb_table.audit_trail.name
      THREAT_INTEL_TABLE  = aws_dynamodb_table.threat_intel.name
      REPORTS_BUCKET      = aws_s3_bucket.findings_reports.id
      WAF_IP_SET_ARN      = aws_wafv2_ip_set.blocked_ips.arn
      KMS_KEY_ARN         = aws_kms_key.security.arn
      AWS_ACCOUNT_ID      = local.account_id
      ENVIRONMENT         = var.environment
    }
  }

  reserved_concurrent_executions = 10  # Prevent runaway remediation

  tracing_config { mode = "Active" }  # X-Ray tracing

  dead_letter_config {
    target_arn = aws_sqs_queue.lambda_dlq.arn
  }
}

resource "aws_sqs_queue" "lambda_dlq" {
  name                      = "${local.name_prefix}-lambda-dlq"
  message_retention_seconds = 86400  # 24 hours
  kms_master_key_id         = aws_kms_key.security.id
}

resource "aws_cloudwatch_log_group" "lambda" {
  for_each          = local.lambda_functions
  name              = "/aws/lambda/${local.name_prefix}-${each.key}"
  retention_in_days = 90
  kms_key_id        = aws_kms_key.security.arn
}

# =============================================================================
# EventBridge Rules
# =============================================================================

resource "aws_cloudwatch_event_rule" "guardduty_ec2" {
  name        = "${local.name_prefix}-guardduty-ec2"
  description = "Route GuardDuty EC2 findings to isolate-ec2 Lambda"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      type = [
        { prefix = "UnauthorizedAccess:EC2/" },
        { prefix = "CryptoCurrency:EC2/" },
        { prefix = "Backdoor:EC2/" },
        { prefix = "Trojan:EC2/" },
        { prefix = "Recon:EC2/" },
        { prefix = "Behavior:EC2/" },
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_ec2" {
  rule      = aws_cloudwatch_event_rule.guardduty_ec2.name
  target_id = "isolate-ec2-lambda"
  arn       = aws_lambda_function.security["isolate-ec2"].arn
}

resource "aws_lambda_permission" "guardduty_ec2" {
  statement_id  = "AllowGuardDutyEC2"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.security["isolate-ec2"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_ec2.arn
}

resource "aws_cloudwatch_event_rule" "guardduty_iam" {
  name        = "${local.name_prefix}-guardduty-iam"
  description = "Route GuardDuty IAM findings to revoke-iam-keys Lambda"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      type = [
        { prefix = "UnauthorizedAccess:IAMUser/" },
        { prefix = "Impact:IAMUser/" },
        { prefix = "CredentialAccess:IAMUser/" },
        { prefix = "Stealth:IAMUser/" },
        { prefix = "Policy:IAMUser/" },
        { prefix = "Exfiltration:IAMUser/" },
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_iam" {
  rule      = aws_cloudwatch_event_rule.guardduty_iam.name
  target_id = "revoke-iam-keys-lambda"
  arn       = aws_lambda_function.security["revoke-iam-keys"].arn
}

resource "aws_lambda_permission" "guardduty_iam" {
  statement_id  = "AllowGuardDutyIAM"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.security["revoke-iam-keys"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_iam.arn
}

resource "aws_cloudwatch_event_rule" "macie_findings" {
  name        = "${local.name_prefix}-macie"
  description = "Route Macie findings to s3-remediation Lambda"
  event_pattern = jsonencode({
    source        = ["aws.macie2"]
    "detail-type" = ["Macie Finding"]
  })
}

resource "aws_cloudwatch_event_target" "macie_findings" {
  rule      = aws_cloudwatch_event_rule.macie_findings.name
  target_id = "s3-remediation-lambda"
  arn       = aws_lambda_function.security["s3-remediation"].arn
}

resource "aws_lambda_permission" "macie" {
  statement_id  = "AllowMacie"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.security["s3-remediation"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.macie_findings.arn
}

resource "aws_cloudwatch_event_rule" "findings_aggregator_schedule" {
  name                = "${local.name_prefix}-aggregator-schedule"
  description         = "Run findings aggregator every 6 hours"
  schedule_expression = "rate(6 hours)"
}

resource "aws_cloudwatch_event_target" "findings_aggregator" {
  rule      = aws_cloudwatch_event_rule.findings_aggregator_schedule.name
  target_id = "findings-aggregator-lambda"
  arn       = aws_lambda_function.security["findings-aggregator"].arn
}

resource "aws_lambda_permission" "aggregator" {
  statement_id  = "AllowScheduler"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.security["findings-aggregator"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.findings_aggregator_schedule.arn
}

# =============================================================================
# CloudWatch Alarms
# =============================================================================
resource "aws_cloudwatch_metric_alarm" "critical_findings" {
  alarm_name          = "${local.name_prefix}-critical-findings"
  alarm_description   = "Alert when CRITICAL security findings spike"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "FindingsBySeverity"
  namespace           = "SecurityAutomation"
  period              = 300
  statistic           = "Sum"
  threshold           = 5
  dimensions          = { Severity = "CRITICAL" }
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
  treat_missing_data  = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  alarm_name          = "${local.name_prefix}-lambda-errors"
  alarm_description   = "Alert when remediation Lambda functions error"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 3
  dimensions          = { FunctionName = "${local.name_prefix}-isolate-ec2" }
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}
