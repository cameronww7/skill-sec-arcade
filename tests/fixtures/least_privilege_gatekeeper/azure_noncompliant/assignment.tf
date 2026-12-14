resource "azurerm_role_assignment" "orders_ci_contributor" {
  scope                = "/subscriptions/00000000-0000-0000-0000-000000000000"
  role_definition_name = "Contributor"
  principal_id         = azuread_service_principal.orders_ci.object_id
}
