# The other half of the chain. This file never mentions iam:PassRole, and the
# principal it attaches to is declared in passrole.tf, not here, so the
# scanner reports the principal as unresolved from this file and leaves the
# join to the attachment_links list below.

resource "aws_iam_policy" "orders_ci_lambda_deploy" {
  name = "orders-ci-lambda-deploy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "CreateAndInvokeOrdersFunctions"
      Effect   = "Allow"
      Action   = ["lambda:CreateFunction", "lambda:AddPermission"]
      Resource = "arn:aws:lambda:us-east-1:111122223333:function:orders-prod-processor"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "orders_ci_lambda_deploy" {
  role       = aws_iam_role.orders_ci.name
  policy_arn = aws_iam_policy.orders_ci_lambda_deploy.arn
}
