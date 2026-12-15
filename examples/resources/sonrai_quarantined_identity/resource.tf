# Quarantine one role. The account is read from the ARN.
#
# Quarantine is applied directly: no sonrai_control_submission is involved. The
# apply returns once the role is quarantined.
resource "sonrai_quarantined_identity" "old_deployer" {
  root_scope = "aws/r-abcd"
  identity   = "arn:aws:iam::123456789012:role/OldDeployer"
}

# Several at once. Any user or role can be listed; it does not have to be one
# the platform reports as unused. Removing an entry releases that identity.
variable "identities_to_quarantine" {
  type = set(string)
  default = [
    "arn:aws:iam::123456789012:user/former-contractor",
    "arn:aws:iam::210987654321:role/RetiredPipeline",
  ]
}

resource "sonrai_quarantined_identity" "listed" {
  for_each   = var.identities_to_quarantine
  root_scope = "aws/r-abcd"
  identity   = each.value
}

# In GCP, name the identity by its principal and give its project. A principal
# does not say which project it lives in.
resource "sonrai_quarantined_identity" "old_pipeline" {
  root_scope  = "gcp/organizations|123456789012"
  resource_id = "my-project"
  identity    = "principal://iam.googleapis.com/projects/-/serviceAccounts/pipeline@my-project.iam.gserviceaccount.com"
}
