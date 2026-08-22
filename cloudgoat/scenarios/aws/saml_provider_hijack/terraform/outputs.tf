output "priya_access_key_id" {
  description = "Priya Access Key ID"
  value       = aws_iam_access_key.priya.id
}

output "priya_secret_access_key" {
  description = "Priya Secret Access Key"
  value       = aws_iam_access_key.priya.secret
  sensitive   = true
}

output "aws_account_id" {
  description = "AWS Account ID"
  value       = data.aws_caller_identity.current.account_id
}
