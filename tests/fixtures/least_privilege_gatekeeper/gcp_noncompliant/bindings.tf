resource "google_organization_iam_binding" "platform_owner" {
  org_id  = "123456789012"
  role    = "roles/owner"
  members = ["group:platform@example.com"]
}

resource "google_storage_bucket_iam_member" "public_exports" {
  bucket = "orders-prod-exports"
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_project_iam_member" "orders_ci_sa_user" {
  project = "orders-prod"
  role    = "roles/iam.serviceAccountUser"
  member  = "serviceAccount:orders-ci@orders-prod.iam.gserviceaccount.com"
}

resource "google_service_account_key" "orders_ci" {
  service_account_id = google_service_account.orders_ci.name
}
