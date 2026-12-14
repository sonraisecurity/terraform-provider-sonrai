# Block third parties nobody has decided on, across the whole organization.
# Every third party already known keeps the access it has today; the mode
# decides what happens to the next one that turns up.
resource "sonrai_third_party_mode" "org" {
  root_scope  = "aws/r-abcd"
  resource_id = "r-abcd"
  mode        = "DEFAULT_BLOCKED"
}

# Where accounts differ, declare the mode per account instead of on a scope
# above them. A mode on a scope owns every account beneath it, so the two
# would undo each other.
variable "account_modes" {
  type = map(string)
  default = {
    "123456789012" = "DEFAULT_BLOCKED"
    "210987654321" = "DEFAULT_GRANTED"
  }
}

resource "sonrai_third_party_mode" "per_account" {
  for_each    = var.account_modes
  root_scope  = "aws/r-efgh"
  resource_id = each.key
  mode        = each.value
}
