gcloud storage buckets add-iam-policy-binding gs://orders-prod-tenant-acme \
  --member="serviceAccount:orders-api@orders-prod.iam.gserviceaccount.com" \
  --role="projects/orders-prod/roles/ordersBucketObjectReader"
