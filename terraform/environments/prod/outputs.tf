output "guardduty_detector_id" {
  description = "GuardDuty detector ID"
  value       = aws_guardduty_detector.main.id
}

output "sns_topic_arn" {
  description = "SNS topic ARN for security alerts"
  value       = aws_sns_topic.security_alerts.arn
}

output "waf_ip_set_arn" {
  description = "WAFv2 IP set ARN — used by block-ip Lambda"
  value       = aws_wafv2_ip_set.blocked_ips.arn
}

output "audit_table_name" {
  description = "DynamoDB audit trail table name"
  value       = aws_dynamodb_table.audit_trail.name
}

output "threat_intel_table_name" {
  description = "DynamoDB threat intelligence table name"
  value       = aws_dynamodb_table.threat_intel.name
}

output "findings_bucket" {
  description = "S3 bucket for security findings reports"
  value       = aws_s3_bucket.findings_reports.id
}

output "cloudtrail_bucket" {
  description = "S3 bucket for CloudTrail logs"
  value       = aws_s3_bucket.cloudtrail_logs.id
}

output "lambda_functions" {
  description = "Lambda function names"
  value = {
    for k, v in aws_lambda_function.security : k => v.function_name
  }
}

output "kms_key_arn" {
  description = "KMS key ARN for encryption"
  value       = aws_kms_key.security.arn
}
