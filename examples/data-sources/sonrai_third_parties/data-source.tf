# Every third party under the root scope.
data "sonrai_third_parties" "org" {
  root_scope = "aws/r-abcd"
}

output "third_party_mode" {
  value = data.sonrai_third_parties.org.mode
}

output "third_parties" {
  value = {
    for tp in data.sonrai_third_parties.org.third_parties : tp.third_party_id => {
      name   = tp.name
      status = tp.status
    }
  }
}

# Narrowed to one account: what each third party has there.
data "sonrai_third_parties" "prod" {
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
}

output "blocked_in_prod" {
  value = [
    for tp in data.sonrai_third_parties.prod.third_parties : tp.name
    if tp.status == "BLOCKED"
  ]
}
