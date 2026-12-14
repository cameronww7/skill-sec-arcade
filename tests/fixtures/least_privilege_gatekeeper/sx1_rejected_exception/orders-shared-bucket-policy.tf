# The same SX-1 claim as sx1_tagged_exception, but expired. Section 18 caps
# exceptions at 90 days and requires re-review to renew, so the underlying
# WC-02 finding must fire again with the rejection reason attached.
#
# least-privilege-exception: sx=SX-1 id=EX-2025-002 owner=orders-team approver=security-leadership expiry=2025-01-31 justification="shared bucket with a per-tenant prefix, TI-06"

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
