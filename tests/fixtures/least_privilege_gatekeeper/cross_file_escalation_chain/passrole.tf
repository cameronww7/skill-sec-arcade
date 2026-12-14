# One half of a cross-file escalation chain. On its own this grant is
# correctly scoped per Section 7.1's PassRole rule: an exact role ARN plus an
# iam:PassedToService condition. It becomes an escalation path only when
# combined with the compute-creation grant in lambda.tf, which is attached to
# the same principal.

resource "aws_iam_role" "orders_ci" {
  name               = "orders-ci"
  assume_role_policy = data.aws_iam_policy_document.orders_ci_trust.json
}

resource "aws_iam_policy" "orders_ci_passrole" {
  name = "orders-ci-passrole"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "PassLambdaExecRoleToLambdaOnly"
      Effect   = "Allow"
      Action   = ["iam:PassRole"]
      Resource = "arn:aws:iam::111122223333:role/orders-prod-lambda-exec"
      Condition = {
        StringEquals = {
          "iam:PassedToService" = "lambda.amazonaws.com"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "orders_ci_passrole" {
  role       = aws_iam_role.orders_ci.name
  policy_arn = aws_iam_policy.orders_ci_passrole.arn
}
