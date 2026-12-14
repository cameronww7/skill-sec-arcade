# A correctly registered SX-1 structural exception. Section 4.3 allows a
# trailing object-key wildcard on an S3 ARN when the bucket and the tenant
# prefix are both exact and the actions are listed individually.
#
# The expiry below is deliberately far in the future so this test fixture
# does not start failing on a calendar date. A real exception is capped at 90
# days by Section 18; this scanner can only verify that the expiry has not
# passed, since the tag does not record when the exception was issued.
#
# least-privilege-exception: sx=SX-1 id=EX-2026-014 owner=orders-team approver=security-leadership expiry=2099-12-31 justification="shared bucket with a per-tenant prefix, TI-06"

resource "aws_iam_policy" "orders_tenant_objects" {
  name = "orders-tenant-objects"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "TenantPrefixObjectsOnly"
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:PutObject"]
      Resource = "arn:aws:s3:::orders-prod-shared/tenant-acme/*"
    }]
  })
}
