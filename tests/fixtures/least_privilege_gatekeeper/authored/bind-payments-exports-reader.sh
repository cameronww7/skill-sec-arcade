gcloud storage buckets add-iam-policy-binding gs://payments-prod-exports \
  --member="serviceAccount:payments-reconciler@payments-prod.iam.gserviceaccount.com" \
  --role="projects/payments-prod/roles/paymentsExportsObjectReader"
