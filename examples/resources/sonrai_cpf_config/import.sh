# Import ID: key for an organization-wide setting.
terraform import sonrai_cpf_config.zombie_threshold 'zombie_threshold_days'

# Import ID: key@root_scope@resource_id for a setting at a scope.
terraform import sonrai_cpf_config.sandbox_auto_quarantine 'auto_quarantine_enabled@aws/r-abcd@ou-ab12-cdef3456'
