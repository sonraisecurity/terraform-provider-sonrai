# Import ID: key for an organization-wide setting.
import {
  to = sonrai_cpf_config.zombie_threshold
  id = "zombie_threshold_days"
}

# Import ID: key@root_scope@resource_id for a setting at a scope.
import {
  to = sonrai_cpf_config.sandbox_auto_quarantine
  id = "auto_quarantine_enabled@aws/r-abcd@ou-ab12-cdef3456"
}
