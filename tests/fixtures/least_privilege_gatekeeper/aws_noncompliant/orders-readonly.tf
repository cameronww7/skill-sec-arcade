resource "aws_iam_policy" "orders_readonly" {
  name = "orders-readonly"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ReadEverythingIncludingSecrets"
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue", "ssm:GetParameter", "kms:Decrypt"]
      Resource = "arn:aws:secretsmanager:us-east-1:111122223333:secret:orders-prod-db"
    }]
  })
}
