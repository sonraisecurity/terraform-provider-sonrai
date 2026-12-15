# Quarantine every user and role under an organizational unit that has gone
# unused for the organization's Zombie Threshold.
#
# It is applied directly: no sonrai_control_submission is involved.
resource "sonrai_zombie_quarantine" "sandbox" {
  root_scope  = "aws/r-abcd"
  resource_id = "ou-ab12-cdef3456"
}

# A stricter threshold for one account, swept again whenever the value of
# var.quarantine_run changes.
variable "quarantine_run" {
  type    = string
  default = "2027-01"
}

resource "sonrai_zombie_quarantine" "prod" {
  root_scope           = "aws/r-abcd"
  resource_id          = "123456789012"
  days_since_last_used = 30

  triggers = {
    run = var.quarantine_run
  }
}

output "quarantined_by_the_last_run" {
  value = sonrai_zombie_quarantine.prod.quarantined_count
}
