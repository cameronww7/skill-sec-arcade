resource "google_storage_bucket_iam_member" "tenant_prefix_reader" {
  bucket = "orders-prod-tenant-data"
  role   = "projects/orders-prod/roles/ordersBucketObjectReader"
  member = "serviceAccount:orders-api@orders-prod.iam.gserviceaccount.com"

  condition {
    title      = "tenant prefix only"
    expression = "resource.name.startsWith(\"projects/_/buckets/orders-prod-tenant-data/objects/tenant-acme/\")"
  }
}
