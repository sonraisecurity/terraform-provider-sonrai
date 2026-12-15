# Every identity in quarantine under the root scope.
data "sonrai_quarantined_identities" "org" {
  root_scope = "aws/r-abcd"
}

output "quarantined" {
  value = {
    for q in data.sonrai_quarantined_identities.org.quarantined : q.identity => {
      account = q.resource_id
      since   = q.quarantined_on
    }
  }
}

# Narrowed to one account, with what is staged and not yet deployed.
data "sonrai_quarantined_identities" "prod" {
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
}

output "waiting_to_deploy_in_prod" {
  value = [
    for s in data.sonrai_quarantined_identities.prod.staged : "${s.action} ${s.identity}"
  ]
}
