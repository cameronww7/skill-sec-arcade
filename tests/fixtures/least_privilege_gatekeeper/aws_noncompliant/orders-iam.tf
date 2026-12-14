resource "aws_iam_role" "orders_app" {
  name               = "orders-app"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role_policy_attachment" "orders_app_admin" {
  role       = aws_iam_role.orders_app.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role_policy_attachment" "orders_app_readonly" {
  role       = aws_iam_role.orders_app.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "orders_app_inline" {
  name = "orders-app-inline"
  role = aws_iam_role.orders_app.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "PassAnyRoleAnywhere"
      Effect   = "Allow"
      Action   = ["iam:PassRole"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_access_key" "orders_app" {
  user = aws_iam_user.orders_app.name
}

resource "aws_iam_user_login_profile" "orders_app" {
  user = aws_iam_user.orders_app.name
}
