# Every setting sonrai_cpf_config can set.
data "sonrai_cpf_configs" "all" {}

output "organization_settings" {
  value = {
    for c in data.sonrai_cpf_configs.all.configs : c.key => {
      value   = c.value
      default = c.default_value
      type    = c.type
      unit    = c.unit
      where   = c.location
    }
  }
}

output "settings_that_can_be_set_at_a_scope" {
  value = [for c in data.sonrai_cpf_configs.all.scoped_configs : c.key]
}

# With a scope: the value of each per-scope setting in effect there, and the
# scope it comes from.
data "sonrai_cpf_configs" "prod" {
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
}

output "in_effect_in_prod" {
  value = {
    for c in data.sonrai_cpf_configs.prod.scoped_configs : c.key => {
      value     = c.value
      set_at    = c.source_scope
      inherited = c.inherited
    }
  }
}

# What has been changed from the defaults, and so is worth bringing under
# sonrai_cpf_config.
output "changed_organization_settings" {
  value = {
    for c in data.sonrai_cpf_configs.all.configs : c.key => c.value
    if c.overridden
  }
}

output "settings_set_at_a_scope" {
  value = [
    for o in data.sonrai_cpf_configs.all.scoped_overrides :
    "${o.key}@${o.root_scope}@${o.resource_id} = ${o.value}"
  ]
}
