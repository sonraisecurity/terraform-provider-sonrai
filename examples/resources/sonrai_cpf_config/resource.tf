# An organization-wide setting: key and value alone.
resource "sonrai_cpf_config" "zombie_threshold" {
  key   = "zombie_threshold_days"
  value = "60"
}

# Values are in the unit the platform stores. This one is stored in seconds,
# and shown in hours in the console.
resource "sonrai_cpf_config" "request_ttl" {
  key   = "pond_request_ttl_in_sec"
  value = tostring(12 * 60 * 60)
}

resource "sonrai_cpf_config" "notify_on_drift" {
  key   = "send_drift_notification"
  value = "true"
}

# A setting at a scope: add root_scope and resource_id. This turns on
# auto-quarantine for everything under one organizational unit.
resource "sonrai_cpf_config" "sandbox_auto_quarantine" {
  key         = "auto_quarantine_enabled"
  value       = "true"
  root_scope  = "aws/r-abcd"
  resource_id = "ou-ab12-cdef3456"
}

resource "sonrai_cpf_config" "sandbox_auto_quarantine_days" {
  key         = "auto_quarantine_days"
  value       = "30"
  root_scope  = "aws/r-abcd"
  resource_id = "ou-ab12-cdef3456"
}

# A JIT maximum of its own for one account. The closest scope that sets one
# wins; everywhere else the organization-wide value applies.
resource "sonrai_cpf_config" "prod_jit_maximum" {
  key         = "max_jit_session_grant_period_hrs"
  value       = "4"
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
}
