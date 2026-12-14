resource "azuread_application_federated_identity_credential" "orders_ci" {
  application_object_id = azuread_application.orders_ci.object_id
  display_name          = "orders-ci"
  audiences             = ["api://AzureADTokenExchange"]
  issuer                = "https://token.actions.githubusercontent.com"
  subject               = "repo:example-org/orders-service:ref:refs/heads/*"
}
