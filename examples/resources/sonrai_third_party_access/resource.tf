data "sonrai_third_parties" "org" {
  root_scope = "aws/r-abcd"
}

locals {
  third_party_ids = {
    for tp in data.sonrai_third_parties.org.third_parties : tp.name => tp.third_party_id
  }
}

# Block one third party in one account.
resource "sonrai_third_party_access" "no_vendor_in_prod" {
  root_scope     = "aws/r-abcd"
  resource_id    = "123456789012"
  third_party_id = local.third_party_ids["Example Vendor"]
  access         = "blocked"
}

# Per account on purpose: a new account added to the list shows up as a
# planned change, where a decision made on an organizational unit would expand
# once and skip accounts added later.
variable "account_ids" {
  type = set(string)
}

resource "sonrai_third_party_mode" "org" {
  root_scope  = "aws/r-abcd"
  resource_id = "r-abcd"
  mode        = "DEFAULT_BLOCKED"
}

resource "sonrai_third_party_access" "monitoring" {
  for_each       = var.account_ids
  root_scope     = "aws/r-abcd"
  resource_id    = each.value
  third_party_id = local.third_party_ids["Example Monitoring"]
  access         = "granted"

  # A mode change discards undeployed access changes on the accounts it
  # touches, so access is staged after it.
  depends_on = [sonrai_third_party_mode.org]
}
