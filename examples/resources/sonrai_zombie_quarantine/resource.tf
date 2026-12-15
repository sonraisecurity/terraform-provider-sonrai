# Quarantine every user and role under an organizational unit that has gone
# unused for the organization's Zombie Threshold.
#
# The sweep is applied directly: no sonrai_control_submission is involved.
resource "sonrai_zombie_quarantine" "sandbox" {
  root_scope  = "aws/r-abcd"
  resource_id = "ou-ab12-cdef3456"
}

# A stricter threshold for one account, swept again whenever the value of
# var.sweep_run changes.
variable "sweep_run" {
  type    = string
  default = "2027-01"
}

resource "sonrai_zombie_quarantine" "prod" {
  root_scope           = "aws/r-abcd"
  resource_id          = "123456789012"
  days_since_last_used = 30

  triggers = {
    run = var.sweep_run
  }
}

output "quarantined_by_the_last_sweep" {
  value = sonrai_zombie_quarantine.prod.quarantined_count
}
