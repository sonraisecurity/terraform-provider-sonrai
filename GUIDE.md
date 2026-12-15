# Operating the Sonrai Terraform provider

The full walkthrough and the per-attribute reference for every resource and
data source. [`README.md`](README.md) covers installation and the shape of a
working configuration; this is the detail behind it.

## Requirements

- Terraform 1.5 or later, or OpenTofu 1.6 or later
- A Sonrai API token issued to an App identity, with write scope

Everything here is a resource or a data source. The provider declares no
Terraform actions, which OpenTofu does not implement, so both tools get the
same thing.

## Provider configuration

```hcl
terraform {
  required_providers {
    sonrai = {
      source  = "sonraisecurity/sonrai"
      version = "~> 0.1"
    }
  }
}

# Configured from SONRAI_ORG and SONRAI_TOKEN.
provider "sonrai" {}
```

| Argument | Environment variable | Default | |
|---|---|---|---|
| `org` | `SONRAI_ORG` | — | required |
| `domain` | `SONRAI_DOMAIN` | `sonraisecurity.com` | optional |
| `token` | `SONRAI_TOKEN` | — | required |

Set the token through `SONRAI_TOKEN`. A token set in configuration is also
written to state.

An argument set in the `provider` block takes precedence over its environment
variable. Set each value in one place: an `org` copied from an example
silently overrides `SONRAI_ORG`.

Blocks in this guide go in any `.tf` file in the directory you run Terraform
from; Terraform reads them all together. Declare `required_providers` once per
directory.

## Walkthrough

A complete configuration that disables one service, protects another, submits
both, and deploys the result.

### Before you start

Collect four things:

| | How to find it |
|---|---|
| Organization name | The first label of your console hostname |
| API token | Issue one to an App identity in the console |
| Root scope | The cloud organization root, such as `aws/r-abcd` |
| Account id | The AWS account id, GCP project id or Azure subscription id to act on |

Export the credentials:

```bash
export SONRAI_ORG=crc12345678
export SONRAI_TOKEN='...'
```

Control keys are the firewall's name for a service — `cloud9`, `iam`,
`sagemaker`. They are listed beside each service in the console.

### Set up the configuration

This walkthrough builds one configuration a block at a time. It is not the same
as [`examples/complete`](examples/complete), which declares the same resources
with `count` and `for_each` so it can be driven from `terraform.tfvars`; follow
one or the other, not a mix, or resource addresses will not line up.

```hcl
terraform {
  required_providers {
    sonrai = { source = "sonraisecurity/sonrai", version = "~> 0.1" }
    aws    = { source = "hashicorp/aws", version = "~> 5.67" }
  }
}

provider "sonrai" {}

provider "aws" {
  region = "us-east-1"
}
```

The AWS provider deploys the CloudFormation template the firewall produces.
Point its credentials at the account reported by `sonrai_deploy_account` — the
delegated admin account where one is configured, the management account
otherwise:

```hcl
data "sonrai_deploy_account" "firewall" {
  root_scope = "aws/r-abcd"
}

output "deploy_target" {
  value = data.sonrai_deploy_account.firewall.account_id
}
```

The template url isn't pre-signed and the bucket lives in the deploy account,
so CloudFormation fetches it with whatever credentials the `aws` provider has.
Apply from the wrong account and you get `S3 error: Access Denied` — after the
submission has already gone through, leaving a transaction counting down to its
24-hour deadline with nothing deployed.

Guard it with a precondition. `aws_caller_identity` reports the credentials
that will actually create the stack:

```hcl
data "aws_caller_identity" "current" {}

resource "sonrai_control_submission" "firewall" {
  root_scope = "aws/r-abcd"

  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == data.sonrai_deploy_account.firewall.account_id
      error_message = "AWS credentials are for the wrong account; the template deploys into ${data.sonrai_deploy_account.firewall.account_id}."
    }
  }
}
```

[`examples/complete`](examples/complete) wires this up.

### Disable a service

Disabling blocks a service outright.

```hcl
resource "sonrai_account_disabled_service" "cloud9_prod" {
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
  control_key = "cloud9"
}
```

### Protect a service

Protecting firewalls a service's sensitive permissions for every identity
except those exempted. Read the platform's suggested exemptions first.

#### 1. Review the suggestions

```hcl
data "sonrai_suggested_exemptions" "iam_prod" {
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
  control_key = "iam"
}

output "iam_suggestions" {
  value = data.sonrai_suggested_exemptions.iam_prod.suggestions
}
```

```bash
terraform apply
terraform output iam_suggestions
```

Each entry names an identity that recently used one of the service's sensitive
permissions. Protecting without exempting these will deny them the permissions
they are using.

#### 2. Declare the protect

Copy the identities you want to keep working into the resource. Non-SSO
identities go in `exempt_identities` as full ARNs, exactly as the suggestions
give them; patterns are not supported there. SSO identities go in
`exempt_sso_actor_ids` using their `sso_actor_id`:

```hcl
resource "sonrai_account_protected_service" "iam_prod" {
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
  control_key = "iam"

  exempt_identities = [
    "arn:aws:iam::123456789012:role/CrossAccountIAMAdminRole",
  ]

  exempt_sso_actor_ids = [
    "someone@example.com",
  ]
}
```

Only the identities listed here are exempted. The platform's suggestions are
not applied automatically.

### Submit and deploy

Nothing takes effect until the staged changes are submitted and the resulting
template deployed. Add both to the same configuration so one apply does the
whole cycle:

```hcl
resource "sonrai_control_submission" "firewall" {
  root_scope = "aws/r-abcd"

  triggers = {
    cloud9_prod = sonrai_account_disabled_service.cloud9_prod.revision
    iam_prod    = sonrai_account_protected_service.iam_prod.revision
  }
}

resource "aws_cloudformation_stack" "firewall" {
  name         = "SonraiCloudPermissionFirewall"
  template_url = sonrai_control_submission.firewall.stack_template_location
  capabilities = ["CAPABILITY_NAMED_IAM"]

  lifecycle {
    prevent_destroy = true
  }
}

data "sonrai_control_transaction" "firewall" {
  transaction_id = sonrai_control_submission.firewall.transaction_id
  wait_for       = "COMPLETED"
  wait_timeout   = "2h"

  depends_on = [aws_cloudformation_stack.firewall]
}
```

Apply with credentials for the deploy account:

```bash
terraform apply
```

List the `revision` of each control in `triggers`. Every resource that stages
changes has one, and it changes whenever the resource stages something, so the
submission runs again for a new control, a changed one and a removed one.

It also covers drift. When something is changed outside Terraform and deployed,
the next plan reverts it in place. Nothing in the configuration changed, so a
trigger built from configured values would stay the same and the revert would
be staged without being submitted. `revision` is unknown in any plan that
changes its resource, which is what makes the submission run.

This walkthrough assumes the firewall has not been deployed under the root
scope before. A control that is already applied — from the console or another
configuration — is rejected rather than taken over. To manage one, import it:
see [Importing an existing deployment](#importing-an-existing-deployment).

### Confirm

```bash
terraform plan
```

`No changes` means every control and exemption read back as declared, and
`rollout.final_status` reads `COMPLETED`.

The controls keep a computed `pending` attribute, which state records as true
from when they were created and a later refresh reads as false — the submission
deploys them after they were read back. Nothing depends on it and it drives no
change, so it is deliberately left out of the outputs: piping a value that
settles on its own into an output turns an invisible refresh into a diff that
only another apply can clear.

### Remove everything

Do not reach for `terraform destroy`. What it does depends on whether the
CloudFormation stack still carries its `prevent_destroy` block, and neither
outcome is the one you want:

- **With the block in place** Terraform refuses to produce a destroy plan at
  all, so nothing happens.
- **Without it** the destroy runs: it deletes the stack, which stops
  enforcement everywhere under the root scope, stages a removal for every
  control on the way down, and drops the submission from state without
  submitting any of them.

That second case is the dangerous one. The staged removals are real and
nothing has submitted them, while Terraform's state now says the controls are
gone. The next submission made with the same token against that root scope
deploys the lot — including one made by another configuration.

Removing controls is a configuration change, not a destroy. Delete them from
the configuration, or empty the maps feeding them, and apply:

```bash
terraform apply
```

One apply does both halves. Each removal stages an unmanage for its control,
discarding that control's exemptions with it; the submission then submits those
removals and updates the CloudFormation stack with the reduced template.

The order holds on its own. `sonrai_control_submission` depends on the control
resources through `triggers`, and Terraform destroys a dependency's removed
instances before creating the resource that depends on them — so every unmanage
is staged before the submission runs. That holds whether you emptied a map or
deleted the resource block outright, which is why this needs no `-target`.

Afterwards no controls remain, no exemptions remain, and Pending Changes is
empty.

This leaves the CloudFormation stack in place, holding a template with nothing
in it. To take that down too, and with it everything under the root scope that
this configuration never managed, use
[Reset everything at once](#reset-everything-at-once) instead — it is the one
teardown that leaves nothing staged behind it.

### Reset everything at once

Unapplies every control under a root scope and tears down the deployment. The
controls return to *staged* rather than being removed, so Terraform state stays
accurate and they can be deployed again.

It is not the same as removing the controls you manage. A reset clears the
whole root scope, not only what Terraform created: controls made in the console
go too, along with constructs this provider does not model, such as quarantined
identities and JIT levels.

A reset cannot finish while the CloudFormation stack is still standing. The
transaction hands off to the cloud, waits for the stack to go, and only then
does the rest of its work. So `sonrai_control_reset` depends on the stack, and
a single apply runs the whole sequence: delete the stack, start the reset, wait
for it to complete.

[`examples/complete`](examples/complete) has this wired up already. The
submission and the stack stand down while `reset` is set, which is what puts
the stack's deletion into the same apply as the reset:

```hcl
locals {
  deployed = var.submit && !var.reset
}

resource "sonrai_control_submission" "firewall" {
  count = local.deployed ? 1 : 0
  # ...
}

resource "aws_cloudformation_stack" "firewall" {
  count = local.deployed ? 1 : 0
  # ...
}

resource "sonrai_control_reset" "firewall" {
  count = var.reset ? 1 : 0

  root_scope = var.root_scope
  confirm    = var.reset_confirm

  depends_on = [aws_cloudformation_stack.firewall]
}
```

**1. Let the stack be deleted.** `prevent_destroy` is on the stack to stop it
being torn down by accident, and a reset tears it down on purpose. Remove the
block from `aws_cloudformation_stack.firewall` in `main.tf`:

```hcl
  lifecycle {
    prevent_destroy = true
  }
```

**2. Arm the reset** in `terraform.tfvars`:

```hcl
reset         = true
reset_confirm = "aws/r-abcd" # write your own root scope here by hand
```

`reset_confirm` is a second variable rather than `var.root_scope` so that one
flipped flag is not enough to clear an organization. Typing the scope is you
saying which organization you mean, and pointing both at the same variable
throws that away. The provider compares the two while the plan is being built
and refuses a mismatch, so a wrong scope stops the run before anything is
deleted.

**3. Apply**, with credentials for the deploy account:

```bash
terraform apply
```

That deletes the stack, starts the reset and waits for it to complete —
`wait_timeout` defaults to `2h`. When the apply returns, the reset is done.
There is nothing to confirm afterwards and no transaction id to carry between
steps; `terraform output reset` reports how it finished.

#### Where this leaves you

Nothing is applied and no stack remains. Every control is staged, exemptions
included, and a plan shows no changes.

To deploy it all again, disarm the reset:

```hcl
reset = false
```

```bash
terraform apply
```

That submits afresh — a new transaction, a new template — and creates the stack
from it. The reset record leaves state on the way, which is the end of it.

To discard the staged controls instead, clear Pending Changes in the console,
then drop the control resources from state:

```sh
terraform state rm 'sonrai_account_disabled_service.this["cloud9@123456789012"]'
terraform state rm 'sonrai_account_protected_service.this["iam_123456789012"]'
```

Addresses there match [`examples/complete`](examples/complete), where the
controls are collections, so they carry a key. `terraform state list` prints
the addresses you actually have.

#### Afterwards

Put `prevent_destroy` back on the stack. Without it the next `terraform
destroy`, or a `submit = false` typed by mistake, deletes the firewall's IAM
footprint with nothing standing in the way.

Leaving `reset = false` in `terraform.tfvars` is safe. Arming it again takes
both variables and a `main.tf` edit, and the plan names the stack it will
destroy before you approve any of it.

### Importing an existing deployment

A firewall already configured in the console can be brought under Terraform
with `import` blocks. Each resource's import ID:

| Resource | Import ID | Example |
|---|---|---|
| `sonrai_account_disabled_service` | `control_key@root_scope@resource_id` | `cloud9@aws/r-abcd@123456789012` |
| `sonrai_account_protected_service` | `control_key@root_scope@resource_id` | `iam@aws/r-abcd@123456789012` |
| `sonrai_exempted_identity` | `identity@root_scope@resource_id`, plus `@sso` for an SSO actor id | `*e/BreakGlass@aws/r-abcd@r-abcd` |
| `sonrai_region_control` | `region_id@root_scope@resource_id` | `ap-south-1@aws/r-abcd@123456789012` |
| `sonrai_jit_configuration` | `root_scope@resource_id` | `aws/r-abcd@123456789012` |
| `sonrai_approvers` | `root_scope@resource_id` | `aws/r-abcd@123456789012` |
| `sonrai_custom_control` | `cloud_type:control_key` | `aws:datadestruction` |
| `sonrai_organization_policy` | The policy id | `a1b2c3d4-0000-4000-8000-000000000000` |
| `sonrai_organization_policy_attachment` | `policy_id@root_scope@resource_id` | `a1b2c3d4-0000-4000-8000-000000000000@aws/r-abcd@ou-abcd-1a2b3c4d` |
| `sonrai_third_party_mode` | `root_scope@resource_id` | `aws/r-abcd@r-abcd` |
| `sonrai_third_party_access` | `third_party_id@root_scope@resource_id` | `2e32503e-0000-4000-8000-000000000000@aws/r-abcd@123456789012` |
| `sonrai_quarantined_identity` | `identity@root_scope`, plus `@resource_id` in GCP | `arn:aws:iam::123456789012:role/OldDeployer@aws/r-abcd` |
| `sonrai_cpf_config` | `key`, or `key@root_scope@resource_id` for a setting at a scope | `zombie_threshold_days`, `auto_quarantine_enabled@aws/r-abcd@ou-abcd-1a2b3c4d` |
| `sonrai_control_submission` | The transaction id | `a1b2c3d4-0000-4000-8000-000000000000` |
| `aws_cloudformation_stack` | The stack name | `SonraiCloudPermissionFirewall` |

`sonrai_control_reset` and `sonrai_zombie_quarantine` cannot be imported; each
records an action, not a setting.

**Import the stack and its submission together.** The stack's `SonraiId`
output names the transaction it is running, as `<org>:<transaction id>`. That
is the last transaction that produced a template, which is not always the most
recent one: a submission that changes nothing deployable leaves the stack, and
this output, as they were.
Import that transaction as the submission. The imported submission takes on
the configured `triggers` without submitting, and its `stack_template_location`
gives the stack a known `template_url`. Without it, the first apply submits
again.

With [`examples/complete`](examples/complete), which keys its resources from
`terraform.tfvars`, `for_each` import blocks (Terraform 1.7 or later) cover
every entry at once:

```hcl
data "aws_cloudformation_stack" "adopt" {
  name = var.stack_name
}

locals {
  adopt_transaction = regex(
    "^[A-Za-z0-9-]+:([0-9a-f-]{36})$",
    data.aws_cloudformation_stack.adopt.outputs["SonraiId"],
  )[0]
}

import {
  to = aws_cloudformation_stack.firewall[0]
  id = var.stack_name
}

import {
  to = sonrai_control_submission.firewall[0]
  id = local.adopt_transaction
}

import {
  for_each = local.disabled_services
  to       = sonrai_account_disabled_service.this[each.key]
  id       = "${each.value.control_key}@${var.root_scope}@${each.value.resource_id}"
}

import {
  for_each = local.region_controls
  to       = sonrai_region_control.this[each.key]
  id       = "${each.value.region_id}@${var.root_scope}@${each.value.resource_id}"
}

import {
  for_each = var.jit_configurations
  to       = sonrai_jit_configuration.this[each.key]
  id       = "${var.root_scope}@${each.key}"
}

import {
  for_each = var.approvers
  to       = sonrai_approvers.this[each.key]
  id       = "${var.root_scope}@${each.key}"
}

import {
  for_each = var.custom_controls
  to       = sonrai_custom_control.this[each.key]
  id       = "${each.value.cloud_type}:${lower(replace(each.value.title, " ", ""))}"
}

# An entry whose control_key names one of custom_controls needs that control's
# real key here instead.
import {
  for_each = var.protected_services
  to       = sonrai_account_protected_service.this[each.key]
  id       = "${each.value.control_key}@${var.root_scope}@${each.value.resource_id}"
}

import {
  for_each = var.exempted_identities
  to       = sonrai_exempted_identity.this[each.key]
  id = join("@", concat(
    [each.value.identity, var.root_scope, coalesce(each.value.resource_id, local.root_id)],
    each.value.sso ? ["sso"] : [],
  ))
}

import {
  for_each = var.third_party_modes
  to       = sonrai_third_party_mode.this[each.key]
  id       = "${var.root_scope}@${each.key}"
}

import {
  for_each = local.third_party_access
  to       = sonrai_third_party_access.this[each.key]
  id       = "${each.value.third_party_id}@${var.root_scope}@${each.value.resource_id}"
}

import {
  for_each = var.quarantined_identities
  to       = sonrai_quarantined_identity.this[each.key]
  id       = "${each.value}@${var.root_scope}"
}

import {
  for_each = var.cpf_configs
  to       = sonrai_cpf_config.organization[each.key]
  id       = each.key
}

import {
  for_each = local.scoped_cpf_configs
  to       = sonrai_cpf_config.scoped[each.key]
  id       = "${each.value.key}@${var.root_scope}@${each.value.resource_id}"
}
```

What to put in `terraform.tfvars` for these three can be read from the
platform. These outputs print each variable ready to paste:

```hcl
data "sonrai_quarantined_identities" "adopt" {
  root_scope = var.root_scope
}

data "sonrai_cpf_configs" "adopt" {}

output "quarantined_identities" {
  value = data.sonrai_quarantined_identities.adopt.identities
}

# Only the settings someone has changed. One left at its default needs no
# resource.
output "cpf_configs" {
  value = {
    for c in data.sonrai_cpf_configs.adopt.configs : c.key => c.value
    if c.overridden
  }
}

output "scoped_cpf_configs" {
  value = {
    for o in data.sonrai_cpf_configs.adopt.scoped_overrides :
    o.resource_id => { (o.key) = o.value }...
    if o.root_scope == var.root_scope
  }
}
```

`scoped_cpf_configs` comes out as a list of one-entry maps per scope; merge
each list into one map when pasting.

Organization policies are imported by id, which the platform assigns. Look the
ids up by name; only a policy written in Sonrai can be imported:

```hcl
data "sonrai_organization_policies" "adopt" {
  root_scope = var.root_scope
}

locals {
  # Fails on two authored policies with one name, which have to be told apart
  # by hand.
  adopt_policy_ids = {
    for p in data.sonrai_organization_policies.adopt.policies : p.name => p.id
    if p.authored
  }
}

import {
  for_each = var.organization_policies
  to       = sonrai_organization_policy.this[each.key]
  id       = local.adopt_policy_ids[coalesce(each.value.name, each.key)]
}

import {
  for_each = local.policy_attachments
  to       = sonrai_organization_policy_attachment.this[each.key]
  id = join("@", [
    local.adopt_policy_ids[coalesce(var.organization_policies[each.value.policy].name, each.value.policy)],
    var.root_scope,
    each.value.resource_id,
  ])
}
```

Then:

1. Fill `terraform.tfvars` with what is deployed, and set `submit = true`.
2. Run `terraform plan`. Every import should show no changes, apart from the
   stack's `template_url` being set and the submission's `triggers` being
   recorded. Any other difference means the configuration does not match what
   is deployed; fix the configuration, not the platform.
3. Apply, then delete the import blocks. Left in place, a new entry added later
   gets an import attempt and fails with `Cannot import non-existent remote
   object`.

Things to know about imported resources:

- **Region controls** have no recorded `previous_state`, so destroying one
  re-enables the region rather than restoring an earlier state.
- **JIT configuration** is authoritative for its scope. List every entitlement
  already enrolled there, or the next apply unenrols it.
- **Protected services** read their exemptions from the platform. Declare the
  same ones, or the next apply changes them.
- **Custom controls** are authoritative for their permission list. Write every
  permission, or the next apply removes the rest and redeploys the control.
- **Approvers** are authoritative for the approvers assigned at their scope.
  List every one, or the next apply removes the rest. Nothing is recorded to
  restore, so destroying one leaves the approval type as it is.
- **Exempted identities** are authoritative for `exempt_from`. List every kind
  the identity is exempt from at that scope, or the next apply removes the
  rest.
- **Organization policies** are authoritative for `content`, the whole
  document. Write all of it, or the next apply replaces it and redeploys the
  policy wherever it is attached.
- **Organization policy attachments** are imported where the policy is
  attached, not where it is inherited. Import at the organizational unit or
  root that `sonrai_organization_policies` reports in `attached_resource_ids`.
- **Quarantined identities** do not have to be imported: one that is already
  quarantined is taken on as it is when created. Either
  way the resource then owns the quarantine, and destroying it releases the
  identity. Bring under Terraform only the identities it should be able to
  release. A large organization can hold thousands that auto-quarantine put
  there; leave those to the platform.
- **Settings** do not have to be imported either: creating one sets the value,
  and a plan over one that already matches changes nothing on the platform.
  Importing is the way to confirm the configuration matches before anything is
  written. Either way, destroying the resource returns an organization-wide
  setting to its default and removes a scope's value, whatever it was before.
- **Third-party modes and access** do not have to be imported: one that
  already matches is taken on as it is when created. Imported, they take the
  platform's reading as their starting point and have no recorded previous
  value, so destroying one leaves the mode or the access as it is.

## Troubleshooting

**`Instance cannot be destroyed` on `aws_cloudformation_stack.firewall`.**
The plan wants to delete the stack, and `prevent_destroy` stopped it; nothing
has changed. In `examples/complete` this almost always means `submit` is
`false` — often because `terraform.tfvars` is missing or was not loaded — which
sets the stack's `count` to 0. Set `submit = true` in `terraform.tfvars`.

Do **not** follow the error's own suggestion to remove `prevent_destroy` or use
`-target`. Either lets the apply delete the stack: the firewall's IAM footprint
for the whole root scope goes, and nothing is unapplied. To take the firewall
down on purpose, use [Reset everything at once](#reset-everything-at-once).

**`no such host` for an organization that is not yours.** An `org` argument in
the `provider` block takes precedence over `SONRAI_ORG`. Remove it — a copied
example's `crc12345678` is the usual cause.

**`Provider produced inconsistent final plan` on the stack's `outputs`.** The
stack's `template_url` was empty in state and the apply gave it a template.
Point `template_url` at `stack_template_location`, not `template_location`:
the latter is empty whenever a submission changes nothing deployable, such as a
JIT change. Applying again clears the error.

**`Cannot import non-existent remote object`.** An `import` block is still in
the configuration for an entry that was never deployed. Delete the import
blocks once the import has been applied.

**`Failed to query available provider packages`.** Check that
`required_providers` has `source = "sonraisecurity/sonrai"` and that the machine
can reach `registry.terraform.io`, or `registry.opentofu.org` with OpenTofu.

**A checksum mismatch on `sonraisecurity/sonrai`.** The lock file records a
different build than the one being installed — usually a local build left in
`~/.terraform.d/plugins/` or a `dev_overrides` entry in `~/.terraformrc`.
Remove it so Terraform uses the signed Registry release, then run
`terraform init` again. Do not delete the lock file to make the error go away
without finding out which build it was expecting.

## Addressing

Every resource that targets part of the cloud hierarchy takes a `root_scope` and
a `resource_id`. `resource_id` is the cloud-native id of the target:

| Target | Example |
|---|---|
| AWS account | `123456789012` |
| GCP project | `my-project` |
| Azure subscription | `00000000-0000-0000-0000-000000000000` |
| AWS organizational unit | `ou-abcd-1a2b3c` |
| AWS organization root | `r-abcd` |

Give ids bare. `my-project` resolves the same as `projects|my-project`, and
already-qualified ids are accepted unchanged.

Which targets a resource accepts depends on what it manages:

| Resource | Accepts |
|---|---|
| `sonrai_account_disabled_service`, `sonrai_account_protected_service`, `sonrai_region_control`, `sonrai_third_party_access` | Accounts only. To cover several accounts, list each one. |
| `sonrai_jit_configuration`, `sonrai_exempted_identity`, `sonrai_approvers`, `sonrai_entitlements`, `sonrai_organization_policy_attachment`, `sonrai_third_party_mode`, `sonrai_zombie_quarantine`, `sonrai_cpf_config` (for a setting at a scope) | Accounts, organizational units and the root. |

`sonrai_custom_control` belongs to the whole organization and takes neither.
`sonrai_organization_policy` takes only the `root_scope` of the AWS
organization it is written for; where it applies is set by its attachments.
`sonrai_third_parties` and `sonrai_quarantined_identities` list a whole
`root_scope`, and take a `resource_id` only to narrow the list to one account
or organizational unit.
`sonrai_quarantined_identity` takes a `root_scope` and the identity's own id. In
AWS the account is in the ARN, so `resource_id` is read from it and need not be
given. In GCP it is the project, and is required.
`sonrai_cpf_config` takes neither for an organization-wide setting, and both
for a setting at a scope.
`sonrai_scope` resolves any of these ids to its path, for reference.

The provider resolves the scope path on every operation, so moving an account
or organizational unit requires no configuration change.

## Identities: ARNs and patterns

Exemptions name identities in two places, and only one of them accepts
patterns:

| Where | Form | Patterns |
|---|---|---|
| `sonrai_exempted_identity.identity` | Smallest pattern that names the identity | **Yes, always** |
| `sonrai_account_protected_service.exempt_identities` | Full ARN, including the account id | **No** |
| `sonrai_suggested_exemptions.identities` | Full ARN (output) | — |
| `exempt_sso_actor_ids`, or `identity` with `sso = true` | SSO actor id, not an ARN | — |

**Exempted identities** are matched as patterns. Prefer a pattern such as
`*e/BreakGlass`: one entry covers the role in every account under the scope,
including accounts added later.

Use the smallest pattern that names the identity, even when the exemption is
for one account. `resource_id` is what limits an exemption to an account. A full ARN
adds nothing but length, and is still repeated in every statement of every
policy for that account:

```hcl
resource "sonrai_exempted_identity" "deploy_robot" {
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
  identity    = "*e/DeployRobot"
  exempt_from = ["service_protect"]
}
```

Keep patterns short. The platform writes each exemption pattern into many
statements of the policies it deploys, and those policies have a size limit.
Every character in a pattern is paid for again in each statement, so a long
pattern can use up room that other controls need. `*e/BreakGlass` names the same
role as `arn:aws:iam::*:role/BreakGlass` at a fraction of the length: the `e/`
is the end of `role/`, and nothing before it needs spelling out.

A short pattern matches any ARN that ends the same way. If your organization
uses `/` in role or user names, for example IAM paths such as
`role/platform/BreakGlass`, `*e/BreakGlass` can match more than you intend.
Spell out enough to tell them apart, such as `*role/BreakGlass`.

**Protected-service exemptions** must be full ARNs, such as
`arn:aws:iam::123456789012:role/CrossAccountIAMAdminRole`. A protect covers
one service in one account, so each exemption names one identity there.
`sonrai_suggested_exemptions` always returns full ARNs, so its `identities` can
be copied or referenced as they are.

To exempt a role from protects in every account, don't list its ARN on each
protect. Use one exempted identity with a pattern:

```hcl
resource "sonrai_exempted_identity" "iam_admin" {
  root_scope  = "aws/r-abcd"
  resource_id = "r-abcd"
  identity    = "*e/CrossAccountIAMAdminRole"
  exempt_from = ["service_protect"]
}
```

This exempts the role from every protected service, not just one. Keep
per-service exemptions on the protect, and use exempted identities for roles
that should get past all protects.

## Resources

### `sonrai_account_disabled_service`

Disables one cloud service in one account, denying its sensitive permissions.
Claims only the service it names. A service already disabled — from the
console, or by another configuration — is rejected rather than adopted; import
it to manage it.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. Forces replacement. |
| `resource_id` | string | required | Id of the account. Forces replacement. |
| `control_key` | string | required | Firewall control key, such as `cloud9`. Forces replacement. |
| `scope` | string | computed | Resolved scope path. |
| `status` | string | computed | `Disabled`, `Protected`, `Unprotected` or `Non-Privileged`. |
| `pending` | bool | computed | True while a staged change has not been deployed. |
| `revision` | string | computed | Changes whenever this resource stages a change. Reference it in the submission's `triggers`. |

Creating the resource stages the change; it takes effect once submitted and
deployed. `status` reads `Disabled` from the moment it is staged.

Changing a managed control outside Terraform causes the next plan to show the
resource as deleted; applying re-stages it.


### `sonrai_account_protected_service`

Protects one cloud service in one account, firewalling its sensitive
permissions for every identity except those exempted. A service already
protected is rejected rather than adopted; import it to manage it.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. Forces replacement. |
| `resource_id` | string | required | Id of the account. Forces replacement. |
| `control_key` | string | required | Firewall control key, such as `iam`. Forces replacement. |
| `exempt_identities` | set(string) | optional | Identities exempt from this control, as full ARNs. Patterns are not supported. Defaults to empty. |
| `exempt_sso_actor_ids` | set(string) | optional | SSO actor ids exempt from this control. Defaults to empty. |
| `timeboxed_exempt_identities` | set(string) | computed | Identities exempt through a time-limited Permissions on Demand grant. |
| `timeboxed_exempt_sso_actor_ids` | set(string) | computed | SSO actor ids exempt through a time-limited Permissions on Demand grant. |
| `scope` | string | computed | Resolved scope path. |
| `status` | string | computed | `Protected`, `Disabled`, `Unprotected` or `Non-Privileged`. |
| `pending` | bool | computed | True while a staged change has not been deployed. |
| `revision` | string | computed | Changes whenever this resource stages a change. Reference it in the submission's `triggers`. |

Exemptions are attributes of the protect, not resources of their own. They are
removed when the control is unmanaged or switched to a disable.

The platform's suggested exemptions are not applied. Read them with
`sonrai_suggested_exemptions` and list the ones you want.

Disabled services do not take control exemptions.

#### Exemptions granted on demand

An identity that hits a protected control can be granted an exemption through
Permissions on Demand. A grant with a time limit is reported in
`timeboxed_exempt_identities` and `timeboxed_exempt_sso_actor_ids` and is left
alone: it expires on its own, and managing it here would mean removing access
the approval workflow granted.

A grant approved **permanently** is indistinguishable from an exemption made
here, so it appears in `exempt_identities` and the next apply removes it. Add
it to the configuration to keep it.


### `sonrai_exempted_identity`

Exempts an identity from whole classes of control at a scope and everything
beneath it. An identity already exempted at the scope is rejected rather than
adopted; import it to manage it. AWS only.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. |
| `resource_id` | string | required | Id of the root, an organizational unit or an account. Pointing it somewhere else forces replacement. |
| `scope` | string | computed | Scope path `resource_id` resolved to. |
| `identity` | string | required | Smallest pattern that names the identity, such as `*e/BreakGlass`, or SSO actor id when `sso`. Forces replacement. |
| `sso` | bool | optional | Whether `identity` is an IAM Identity Center user. Defaults to false. Forces replacement. |
| `exempt_from` | set(string) | required | `service_protect`, `service_block`, `quarantine`, `region_block`, `jit`, `tamper_protect`. |
| `pending` | bool | computed | True while a staged change has not been deployed. |
| `revision` | string | computed | Changes whenever this resource stages a change. Reference it in the submission's `triggers`. |

This is not the per-control exemption on `sonrai_account_protected_service`.
That one names identities exempt from a single control; this exempts an
identity from every control of the listed kinds.

Identities are matched as patterns, and a pattern is the recommended form. One
entry covers every account (see
[Identities: ARNs and patterns](#identities-arns-and-patterns)):

```hcl
resource "sonrai_exempted_identity" "break_glass" {
  root_scope  = "aws/r-abcd"
  resource_id = "r-abcd"
  identity    = "*e/BreakGlass"
  exempt_from = ["service_protect", "service_block"]
}
```

`resource_id` says where the exemption is defined. The root's own id, `r-abcd`
above, exempts across the whole organization; an organizational unit or account
id limits it to that and everything beneath. The id is resolved to its path on
every run, so an account or organizational unit that is moved needs no change
here.

The platform holds one entry per identity at a scope, so `exempt_from` carries
every kind at once.

`exempt_from` is the complete list. Changing it on an existing exemption stages
the difference from what is deployed, so a kind taken out of the list is removed
when the change is submitted and deployed, and the identity stays exempt from
the rest throughout. A kind added outside Terraform shows up as drift and is
removed the same way unless it is added to `exempt_from`.

Scopes are exact: an
exemption defined at a root scope is in force in every account under it but
belongs to the root, and is not readable as an entry at the account.

Management-account scopes are rejected when the change is deployed, not when it
is staged.

The platform's own built-in exemptions, such as the AWS reserved and StackSet
execution roles, cannot be removed. Drop them from state with
`terraform state rm` rather than destroying them.


### `sonrai_jit_configuration`

Configures Just-in-Time access at a scope. AWS only.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. |
| `resource_id` | string | required | Id of an account, organizational unit or the root. |
| `scope` | string | computed | Scope path `resource_id` resolved to. |
| `deny_first` | bool | optional | Deny every entitlement not enrolled here. Defaults to false. |
| `enrolled_entitlements` | set(object) | optional | `name`, `type`, `auto_pod`. |
| `pending` | bool | computed | True while a staged change has not been deployed. |
| `revision` | string | computed | Changes whenever this resource stages a change. Reference it in the submission's `triggers`. |

Declaring this resource replaces whatever the scope already has: enrolments
absent from `enrolled_entitlements` are unenrolled, and `deny_first` takes the
value declared here.

Each entitlement takes a `name` — the permission set, account access role or
SAML role as the platform names it — an optional `type` of
`AWS_PERMISSION_SET` (the default), `AWS_ACCOUNT_ACCESS_ROLE` or
`AWS_SAML_ROLE`, and `auto_pod` — AutoPoD in the console — which approves
protected actions through that entitlement without a Permissions on Demand
request.

```hcl
resource "sonrai_jit_configuration" "org" {
  root_scope  = "aws/r-abcd"
  resource_id = "r-abcd"
  deny_first  = true

  enrolled_entitlements = [
    { name = "PowerUserAccess" },
    { name = "BreakGlassAccess", type = "AWS_ACCOUNT_ACCESS_ROLE", auto_pod = true },
  ]
}
```

`resource_id` is the id of an account, an organizational unit or the root
itself, and the configuration covers everything beneath it. The id is resolved
to its path on every run, reported as `scope`, so an account or organizational
unit that is moved needs no change here. Pointing `resource_id` somewhere else
replaces the resource.

The platform replaces the whole configuration at a scope in one call, so this
resource is authoritative for the scope it names. An entitlement enrolled from
the console and left out of `enrolled_entitlements` is unenrolled on the next
apply.

Scopes are exact. An enrolment at an ancestor governs this scope but is not a
record here, so it is not reported and cannot be managed from here; declare it
on the ancestor's own resource.

Destroying the resource clears deny-first and every enrolment at the scope.
There is no delete for a JIT configuration, so removal is a write of the empty
configuration; where the change was staged and never deployed, that cancels the
staged row rather than adding a second one.


### `sonrai_region_control`

Enables or disables one cloud region in one account. AWS only.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. Forces replacement. |
| `resource_id` | string | required | AWS account id. OUs and roots are not accepted. Forces replacement. |
| `region_id` | string | required | Cloud region id, such as `ap-south-1`. Forces replacement. |
| `state` | string | required | `disabled` or `enabled`. |
| `previous_state` | string | computed | The state the account had before this resource, which destroy restores. |
| `scope` | string | computed | Canonical scope path the account resolved to. |
| `status` | string | computed | `ENABLED` or `DISABLED`. |
| `pending` | bool | computed | True while a staged change has not been deployed. |
| `revision` | string | computed | Changes whenever this resource stages a change. Reference it in the submission's `triggers`. |
| `critical` | bool | computed | Whether the platform treats the region as critical. |
| `region_name` | string | computed | Human-readable name. |

Regions are enabled by default, and which regions exist comes from the cloud —
the platform tracks what each account has switched on, so a region the account
does not have cannot be controlled. Disabling one stops the firewall deploying
into it.

Accounts only, for the same reason as the service controls: a control staged at
an OU or root expands to the accounts present at the time, and an account added
later does not join it — while the container's aggregate status keeps reading
as the declared state, hiding the gap from every plan. Declaring per account
makes a new account a visible planned change:

```hcl
resource "sonrai_region_control" "no_apac" {
  for_each    = var.account_ids
  root_scope  = "aws/r-abcd"
  resource_id = each.value
  region_id   = "ap-south-1"
  state       = "disabled"
}
```

`state` is declared rather than implied, because enabling is an override and
not merely the absence of a disable: one account can opt back in to a region
disabled for the accounts around it.

A critical region cannot be disabled, and a region not enabled in the account
cannot be controlled at all. The platform accepts both requests and silently
does nothing, so the provider checks first and fails the apply rather than
reporting a change it did not make. A declaration the platform already
satisfies is rejected the same way: it would record a control this
configuration never caused.

Destroying the resource restores the state the account had before it —
`previous_state`, recorded at create. An imported control has no recorded
state, so destroying it re-enables the region.


### `sonrai_control_submission`

Submits every change staged under a root scope as one transaction.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Forces replacement. |
| `triggers` | map(string) | optional | Values that produce a new submission when they change. Forces replacement. |
| `wait` | bool | optional | Wait for the transaction to settle. Defaults to `true`. |
| `wait_timeout` | string | optional | Go duration. Defaults to `30m`, maximum `24h`. |
| `transaction_id` | string | computed | |
| `status` | string | computed | Platform transaction status. Only `COMPLETED`, `FAILED` and `CANCELED` are terminal; intermediate values vary with what is being deployed. |
| `status_message` | string | computed | |
| `template_location` | string | computed | CloudFormation template this transaction produced, empty when none is required. |
| `stack_template_location` | string | computed | Template the stack should run: `template_location`, or the one already deployed when this transaction produced none. Use this as the stack's `template_url`. |

Use `stack_template_location` as the stack's `template_url`. It never goes
empty once a template has been deployed, so a submission that changes nothing
deployable leaves the stack as it is. The platform's pre-signed download URL is
deliberately not exposed, here or on `sonrai_control_transaction`: it is a
short-lived credential and would sit in state.

Reference the `revision` of each control it covers in `triggers`, so that
anything one of them stages produces a new submission. That includes a plan
that only reverts a change made outside Terraform.

Use one submission per root scope, and do not run concurrent applies against the
same root scope. A submission covers every change the token's identity has
staged under it, whether or not this configuration staged it, along with
changes the platform has queued for the whole organization, such as denies for
newly discovered third parties. Changes another user staged are left for that
user to submit, so give each configuration its own App identity.

A plan that creates or replaces the submission checks what is already pending
under the root scope and warns when it finds anything, naming up to twenty of
the changes. Nothing in the configuration has staged yet at that point, so
these came from somewhere else: an earlier apply that did not finish, another
configuration or a console session using the same identity, or the platform.
The submission deploys them with everything the plan shows. Clear the ones that
should not go out, in Pending Changes in the console, before applying. The
warning cannot see anything staged between the plan and the apply.

A submission that finds nothing staged starts no deployment. That happens when
`triggers` change without any resource staging anything, such as a trigger
being renamed. The resource records the most recent transaction already
deployed, the apply warns that nothing was submitted, and the stack is left as
it is.

Waiting ends when the transaction reaches a terminal status or produces a
template, whichever comes first. Use `sonrai_control_transaction` after
deploying to wait for completion.

Raise `wait_timeout` for a first rollout across a very large organization; two
hours is not unusual. Transactions expire after 24 hours, so that is the
ceiling.

Cancelling a transaction returns its changes to staged. The submission is then
removed from state on the next refresh, so the following plan proposes a fresh
submission for those still-staged changes.

Destroying the resource removes it from state without reverting the submitted
changes.


### `sonrai_control_reset`

Rolls every control under a root scope back to staged and tears down the
deployment. See [Reset everything at once](#reset-everything-at-once).

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope to reset. Forces replacement. |
| `confirm` | string | required | Must repeat `root_scope` exactly. Forces replacement. |
| `wait` | bool | optional | Wait for the reset to complete. Defaults to `true`. |
| `wait_timeout` | string | optional | Go duration. Defaults to `2h`, maximum `24h`. |
| `transaction_id` | string | computed | |
| `status` | string | computed | |
| `status_message` | string | computed | |

**Destructive and organization-wide.** It clears the whole root scope, not only
what Terraform manages: controls created in the console go too, along with
quarantined identities and JIT levels.

The transaction cannot complete while the firewall's CloudFormation stack
exists — it waits for the stack to go before doing the rest of its work. Give
the resource a `depends_on` for the stack so one apply deletes the stack and
then runs the reset.

`confirm` is compared with `root_scope` while the plan is built, not when it is
applied, so a mismatch stops the run before the stack is deleted. Write it out
by hand: pointing both attributes at the same variable makes the check satisfy
itself.

Destroying the resource forgets the reset. It does not undo it, and nothing
needs undoing — the controls it unapplied are staged, and submitting them
deploys them again.

### `sonrai_approvers`

Sets who approves access requests at an account, organizational unit or root,
and who is allowed to.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. Forces replacement. |
| `resource_id` | string | required | Id of an account, organizational unit or the root. Forces replacement. |
| `scope` | string | computed | Scope path `resource_id` resolved to. |
| `approvers` | set(string) | required | Email addresses of users and groups, in lower case. May be empty. At most 100. |
| `approval_type` | string | required | `exclude_self`, `assigned_approvers` or `everyone_at_scope`. |
| `previous_approval_type` | string | computed | The approval type the scope had before this resource, which destroy restores. |

```hcl
resource "sonrai_approvers" "prod" {
  root_scope    = "aws/r-abcd"
  resource_id   = "123456789012"
  approvers     = ["cloud-approvers@example.com", "amy@example.com"]
  approval_type = "exclude_self"
}
```

Unlike the control resources, `resource_id` also takes an organizational unit
such as `ou-ab12-cdef3456` or the root itself, such as `r-abcd`. The id is
resolved to its path on every run, so an account or organizational unit that is
moved needs no change here.

This is the one resource that does not stage. It takes effect when it is
applied, it has no `revision`, and it does not belong in a submission's
`triggers`.

`approval_type` decides who may approve:

- `exclude_self`: the assigned approvers, but never their own request.
- `assigned_approvers`: the assigned approvers, their own requests included.
- `everyone_at_scope`: anyone, their own requests included.

The resource is authoritative for the approvers assigned at its scope. Any
assigned there and left out of `approvers` are removed. Approvers a scope
inherits from its parents are not listed and not affected, so an empty
`approvers` leaves the scope to the ones it inherits. A scope that already has
approvers of its own is rejected rather than adopted; import it.

Approver exceptions, the conditional approver rules set on a scope in the
console, are not managed here and are left as they are. The platform replaces a
scope's exceptions with whatever a write sends, so every create, change and
destroy reads them and sends them back unchanged. An apply warns if any are
missing afterwards.

Two things happen beyond the scope's own approver list:

- **People can be invited and granted a role.** An address that is not yet a
  Sonrai user is sent an invite, and an approver without an approver role is
  granted `CloudPermissionFirewallApprover`. Removing the approver later undoes
  neither.
- **The approval type is copied down.** The platform also writes it to every
  scope beneath this one that has no approvers of its own. A `sonrai_approvers`
  on one of those scopes reports that as drift, so declare the same
  `approval_type` there or give the scope approvers.

Destroying the resource removes the scope's approvers and restores
`previous_approval_type`. An imported resource has nothing recorded to restore,
so destroying it leaves the approval type as it is.

The token's identity needs the `edit.cloudcontrols` permission.

### `sonrai_custom_control`

Defines a custom control: a named group of permissions the firewall can protect
or block, alongside the services it ships with. AWS and GCP.

| Attribute | Type | | |
|---|---|---|---|
| `title` | string | required | Name of the control. A title that gives a different `control_key` forces replacement. |
| `cloud_type` | string | required | `aws` or `gcp`. Forces replacement. |
| `description` | string | required | What the control is for. |
| `permissions` | set(string) | required | The complete list, such as `s3:DeleteBucket`. At most 1000. |
| `control_key` | string | computed | Key to attach the control by. |
| `revision` | string | computed | Changes when a deployed control needs redeploying. Reference it in the submission's `triggers`. |
| `delete_timeout` | string | optional | How long destroy waits for a removal already being deployed. Defaults to `30m`. |

```hcl
resource "sonrai_custom_control" "data_destruction" {
  title       = "Data Destruction"
  cloud_type  = "aws"
  description = "Deleting buckets, tables and snapshots"
  permissions = ["s3:DeleteBucket", "dynamodb:DeleteTable", "ec2:DeleteSnapshot"]
}

resource "sonrai_account_protected_service" "data_destruction" {
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
  control_key = sonrai_custom_control.data_destruction.control_key
}
```

A custom control belongs to the whole organization, not to a root scope, so it
takes no `root_scope` or `resource_id`. Defining one is not staged: it exists
as soon as it is applied. On its own it protects nothing. Attach it to an
account by giving its `control_key` to `sonrai_account_protected_service` or
`sonrai_account_disabled_service`, and that part is staged and submitted like
any other control. Referring to `control_key` through the resource, rather than
typing the key, is what makes Terraform define the control before attaching it.

**The key comes from the title.** The platform lower-cases the title and
removes its spaces, so `Data Destruction` becomes `datadestruction`. A control
cannot be renamed: a title that gives a different key is a different control,
and replaces this one. A change of case or spacing alone keeps the key and
renames the control in place. A title that matches a built-in control is
rejected.

**The plan checks the definition.** Every permission has to exist for
`cloud_type`, and the plan fails naming any that do not, before anything is
changed. Case is not significant in a permission; the spelling in the
configuration is kept. For GCP, use the `service.googleapis.com/resource.verb`
form.

**An existing control is not adopted.** A name already taken, by a control made
in the console or by another configuration, is rejected with the command to
import it. `sonrai_custom_controls` lists what exists.

**Editing one that is not attached** takes effect at once and needs nothing
deployed.

**Editing the permissions of one that is deployed needs a redeploy.** The
definition changes at once, but every account it is deployed in keeps enforcing
the old list until its root scope is submitted and deployed again. `revision`
moves when that is needed, so with it in the submission's `triggers` the same
apply redeploys:

```hcl
resource "sonrai_control_submission" "firewall" {
  root_scope = "aws/r-abcd"
  triggers = {
    protect = sonrai_account_protected_service.data_destruction.revision
    control = sonrai_custom_control.data_destruction.revision
  }
}
```

The apply warns with every root scope that needs it. A control is shared by the
organization, so that can include root scopes this configuration does not
submit; the change waits in their Pending Changes until someone deploys it. If
an apply stops after the edit and before the submission, `revision` keeps
moving on each refresh until the redeploy has happened, so the next apply
submits it. The same applies when the control was first deployed between the
plan and the apply: the warning then says to apply again. Editing only the
description needs no redeploy.

**Destroying one that is attached takes two applies.** The platform will not
delete a control that is still deployed, and detaching one only takes effect
once that change is submitted and deployed. A plan that would destroy a
deployed control is rejected, naming where it is deployed, before anything is
changed:

1. Remove the control from every account that uses it, keeping this resource,
   and apply. The detach is submitted and deployed.
2. Remove this resource and apply again.

The two cannot share an apply. Terraform will not start the submission that
deploys the detach until the control has been destroyed, and the control cannot
be destroyed until that submission has finished. Where the control is deployed
by another configuration, or was attached in the console, it has to be detached
there. Attachments that were staged and never deployed do not stop a destroy,
and are discarded with the control.

The token's identity needs permission to edit cloud controls.

### `sonrai_organization_policy`

Defines an organization policy: a service control policy or resource control
policy of your own that the firewall deploys alongside its own. AWS only.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Root scope of the AWS organization. Forces replacement. |
| `name` | string | required | Can be changed in place. Cannot start with `Sonrai`. |
| `policy_type` | string | required | `SERVICE_CONTROL_POLICY` or `RESOURCE_CONTROL_POLICY`. Forces replacement. |
| `content` | string | required | The whole policy document, as JSON. |
| `description` | string | optional | Can be changed, but not removed once set. |
| `id` | string | computed | Id to attach and import the policy by. |
| `revision` | string | computed | Changes when a deployed policy needs redeploying. Reference it in the submission's `triggers`. |

```hcl
resource "sonrai_organization_policy" "deny_leaving_org" {
  root_scope  = "aws/r-abcd"
  name        = "deny-leaving-organization"
  policy_type = "SERVICE_CONTROL_POLICY"
  description = "Accounts cannot remove themselves from the organization"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = ["organizations:LeaveOrganization"]
      Resource = "*"
    }]
  })
}
```

Sonrai does not create a separate policy in AWS. When the policy is deployed
its statements are packed into the policies Sonrai already manages at each
scope, so it uses none of the scope's policy attachment slots.

Defining a policy is not staged: it exists in Sonrai as soon as it is applied,
and on its own it is in force nowhere. Attach it with
`sonrai_organization_policy_attachment`, and that part is staged and submitted
like any other control.

**The plan checks the document.** The platform reviews it during the plan, and
the plan fails with what it finds: an action that does not exist, a statement
with no `Effect`, a resource control policy with no `Principal`, a document
over the size limit for its type. Write `content` with `jsonencode` or
`data.aws_iam_policy_document`; formatting and key order are not significant.

**An existing policy is not adopted.** The platform does not keep policy names
unique, so the provider checks instead: a name a managed policy already has is
rejected with the command to import it. `sonrai_organization_policies` lists
what exists. Only a policy written in Sonrai can be imported. One that Sonrai
discovered in AWS is listed by the data source and cannot be managed here.

**Editing one that is not attached** takes effect at once and needs nothing
deployed. That includes its name: the policy is identified by its id, so a
rename is an edit, not a replacement.

**Editing one that is deployed needs a redeploy.** The definition changes at
once, but everywhere it is deployed keeps enforcing the old document until its
root scope is submitted and deployed again. `revision` moves when that is
needed, so with it in the submission's `triggers` the same apply redeploys:

```hcl
resource "sonrai_control_submission" "firewall" {
  root_scope = "aws/r-abcd"
  triggers = {
    attachment = sonrai_organization_policy_attachment.workloads.revision
    policy     = sonrai_organization_policy.deny_leaving_org.revision
  }
}
```

The apply warns with every root scope that needs it. A policy can be attached
in more than one AWS organization, so that can include root scopes this
configuration does not submit; the change waits in their Pending Changes until
someone deploys it. If an apply stops after the edit and before the
submission, `revision` keeps moving on each refresh until the edit is
deployed, so the next apply submits it. The same applies when the policy was
first deployed between the plan and the apply: the warning then says to apply
again. Until it is deployed, an edit can be
reverted from Pending Changes in the console; the next plan reports that as
drift and puts the edit back.

**Removing one that is attached takes two applies.** The platform will not
delete a policy that is still deployed, and detaching one only takes effect
once that change is submitted and deployed. So:

1. Remove its `sonrai_organization_policy_attachment` resources, keep the
   policy, and apply. The submission deploys the detachment.
2. Remove the policy and apply again.

A plan that would destroy a deployed policy in one step is rejected, naming
the scopes it is deployed at, before anything is changed. The same goes for a
change that replaces it, such as a new `policy_type`, and for a
`terraform destroy` of the whole configuration. An attachment made in the
console or by another configuration has to be detached there first.
Attachments that were staged and never deployed are discarded with the policy.

The token's identity needs the `edit.cloudcontrols` permission. Changing a
policy changes it everywhere it is attached, so an identity restricted to part
of the organization can only edit or remove a policy whose attachments all
fall inside what it holds.

### `sonrai_organization_policy_attachment`

Attaches an organization policy to an account, organizational unit or the
root of an AWS organization.

| Attribute | Type | | |
|---|---|---|---|
| `policy_id` | string | required | The `id` of a `sonrai_organization_policy`. Forces replacement. |
| `root_scope` | string | required | Root scope of the AWS organization. Forces replacement. |
| `resource_id` | string | required | Account, organizational unit or root id. Forces replacement. |
| `scope` | string | computed | Scope path `resource_id` resolved to. |
| `revision` | string | computed | Reference it in the submission's `triggers`. |

```hcl
resource "sonrai_organization_policy_attachment" "workloads" {
  policy_id   = sonrai_organization_policy.deny_leaving_org.id
  root_scope  = "aws/r-abcd"
  resource_id = "ou-abcd-1a2b3c4d"
}
```

The policy applies at the target and everything beneath it, including
accounts added later. Attaching and detaching are staged: neither is in force
until the root scope is submitted and deployed.

**An existing attachment is not adopted.** A policy that already reaches the
target is rejected with the command to import the attachment.

**Attach at one level of a branch.** The platform records the policy at every
scope beneath an attachment and does not say which one it was attached at. An
attachment to an account whose organizational unit is also attached cannot be
told apart from inheritance: it reads as present for as long as the unit's
does, and creating it is rejected as already attached. The platform also
refuses to detach at a scope the policy reaches only from above.

### `sonrai_third_party_mode`

Sets what a scope does with third parties nobody has decided on. AWS only.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. Forces replacement. |
| `resource_id` | string | required | Account id, organizational unit id, or the root's own id. Forces replacement. |
| `mode` | string | required | `DEFAULT_GRANTED` or `DEFAULT_BLOCKED`. After a refresh, what the platform reports, which can be `MIXED`. |
| `previous_mode` | string | computed | The mode the scope had before this resource, which destroy restores. Empty when imported. |
| `scope` | string | computed | Canonical scope path `resource_id` resolved to. |
| `pending` | bool | computed | True while a staged mode change has not been deployed. |
| `revision` | string | computed | Changes whenever this resource stages a change. Reference it in the submission's `triggers`. |

```hcl
resource "sonrai_third_party_mode" "org" {
  root_scope  = "aws/r-abcd"
  resource_id = "r-abcd"
  mode        = "DEFAULT_BLOCKED"
}
```

The mode is a default, not a sweep. Switching it keeps the access every third
party already known at the scope has today, and changes what happens to one
that turns up later. Read `sonrai_third_parties` first to see what a switch
would leave granted, and use `sonrai_third_party_access` to change any of it.

Organizational units and the root are accepted. The mode is set on the
accounts beneath the scope at the time, so an account that joins later keeps
the platform default of `DEFAULT_GRANTED`. Unlike the service and region
controls, the gap is not hidden: the scope reads `MIXED`, the next plan shows
`mode` changing back to the declared value, and applying it covers the new
account.

That also means a mode declared at a scope owns every account beneath it. Do
not declare a different mode on something inside it; each resource would read
the other's change as drift and undo it. Where accounts differ, declare the
mode per account.

Switching the mode discards undeployed third-party access changes that the
same identity staged on the accounts it touches. Give every
`sonrai_third_party_access` under the scope a `depends_on` naming the mode, so
access is staged after it.

A scope that already has the declared mode is adopted and nothing is staged.
Destroying the resource restores `previous_mode`. An imported mode has no
recorded previous mode and is left as it is, with a warning: destroy never
opens or closes access on a guess. A scope with no accounts enrolled in the
firewall beneath it has nothing to set a mode on, and the apply fails saying
so.

### `sonrai_third_party_access`

Grants or blocks one third party in one account. AWS only.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. Forces replacement. |
| `resource_id` | string | required | AWS account id. OUs and roots are not accepted. Forces replacement. |
| `third_party_id` | string | required | Id of the third party, from `sonrai_third_parties`. Forces replacement. |
| `access` | string | required | `granted` or `blocked`. After a refresh, what the platform reports. |
| `previous_access` | string | computed | The access the third party had before this resource, which destroy restores. Empty when imported. |
| `scope` | string | computed | Canonical scope path the account resolved to. |
| `third_party_name` | string | computed | Name the platform has for the third party. |
| `pending` | bool | computed | True while a staged change has not been deployed. |
| `revision` | string | computed | Changes whenever this resource stages a change. Reference it in the submission's `triggers`. |

```hcl
data "sonrai_third_parties" "org" {
  root_scope = "aws/r-abcd"
}

locals {
  third_party_ids = {
    for tp in data.sonrai_third_parties.org.third_parties : tp.name => tp.third_party_id
  }
}

resource "sonrai_third_party_access" "no_vendor" {
  for_each       = var.account_ids
  root_scope     = "aws/r-abcd"
  resource_id    = each.value
  third_party_id = local.third_party_ids["Example Vendor"]
  access         = "blocked"
}
```

This is the decision for one third party. The third party does not have to have
reached the account yet, so in a `DEFAULT_GRANTED` account one can be blocked
ahead of time.

Accounts only, for the same reason as the service controls: a decision staged
at an OU or root expands to the accounts present at the time, and an account
added later does not join it.

A third party that already has the declared access is adopted and nothing is
staged. That includes one the mode already covers: declaring `blocked` in an
account that is `DEFAULT_BLOCKED` records nothing on the platform. Where the
third party has not been seen in that account, the apply says so with a warning,
and the console does not list it there. If a later mode switch changes what the
third party gets, it has the new access until the next plan shows `access`
changing and the apply re-stages it. Destroying the resource restores `previous_access`; an imported decision
is left as it is, with a warning.

The platform lists some third parties for reference without controlling them,
Sonrai itself among them. `sonrai_third_parties` marks these `display_only`,
and declaring one fails the apply.

### `sonrai_quarantined_identity`

Holds one identity in quarantine, which denies it every action until it is
released: an IAM user or role in AWS, a service account in GCP.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. Forces replacement. |
| `identity` | string | required | The identity's own id: an ARN in AWS, a principal in GCP. Patterns and groups are not accepted. Forces replacement. |
| `resource_id` | string | optional in AWS, required in GCP | Account or project the identity is quarantined in. In AWS it is read from the ARN when left out, and must match it when given. |
| `scope` | string | computed | Canonical scope path of that account or project. |
| `name` | string | computed | Name the platform lists the identity under. |
| `quarantined_on` | string | computed | When it went into quarantine, in RFC 3339. |

```hcl
resource "sonrai_quarantined_identity" "old_deployer" {
  root_scope = "aws/r-abcd"
  identity   = "arn:aws:iam::123456789012:role/OldDeployer"
}
```

Any user or role can be quarantined. It does not have to be one the platform
lists as unused. IAM Identity Center roles are refused.

In GCP, name the identity by its principal and give the project. A principal
does not say which project it lives in, so `resource_id` is required, and the
identity is quarantined in that project:

```hcl
resource "sonrai_quarantined_identity" "old_pipeline" {
  root_scope  = "gcp/organizations|123456789012"
  resource_id = "my-project"
  identity    = "principal://iam.googleapis.com/projects/-/serviceAccounts/pipeline@my-project.iam.gserviceaccount.com"
}
```

In GCP only service accounts can be quarantined. A user principal is refused
at plan time: the platform would accept it, report success, and quarantine
nothing. `sonrai_quarantined_identities` shows the form of every identity
already in quarantine.

**Quarantine is applied directly, not staged.** Unlike the controls, it needs
no `sonrai_control_submission`: create returns once the identity is
quarantined, and destroy once it is released. The platform applies
each change in a transaction of its own, which waits behind any other running
for the root scope, and the apply waits with it for up to 30 minutes.

In AWS, quarantine is enforced through the controls already deployed. Until
at least one service is protected or disabled and deployed in the
organization, the platform refuses. It reports the refusal as an internal
error that does not give the reason, so the provider adds a warning that does.
In a configuration that also deploys the first
controls, give the quarantines a `depends_on` naming what confirms the
rollout, as [`examples/complete`](examples/complete) does:

```hcl
resource "sonrai_quarantined_identity" "this" {
  for_each   = var.quarantined_identities
  root_scope = var.root_scope
  identity   = each.value

  depends_on = [data.sonrai_control_transaction.firewall]
}
```

An identity that is already quarantined is adopted as it is. Destroying the
resource releases the identity, including one it adopted.

The platform reports success for two quarantines it does not apply: an
identity an applied tag exemption protects, and an identity it then finds it
cannot quarantine. The provider checks after
every change, and fails the apply naming the identity and quoting what the
platform's transaction ended with.

While a transaction is already applying a change for the identity, create and
destroy both stop with an error and change nothing. Apply again once it has
finished.

A quarantine or a release waits its turn behind any other change being rolled
out under the same root scope, including a control submission still waiting on
its CloudFormation stack. The provider waits up to 30 minutes for it. Past
that it fails the apply without recording the change, and the change is still
queued: the next apply finds it in progress, and adopts it once it has landed.

The platform applies each identity in a transaction of its own, one at a time
for a root scope, so many of them in one apply take about four seconds each:
200 take roughly a quarter of an hour. To quarantine everything unused under
a scope, `sonrai_zombie_quarantine` does it in one transaction.

Applying a quarantine or a release discards any other quarantine change the
same Sonrai identity has staged in the console and not deployed.

Import with `identity@root_scope` in AWS, and
`identity@root_scope@resource_id` in GCP. That is also the resource's `id`.

The platform holds an identity in quarantine once for the whole organization.
A GCP service account already quarantined in another project than the one
`resource_id` names is not adopted: the apply fails and says where it is.

#### Alongside auto-quarantine

Each resource holds one named identity and nothing else, so what
auto-quarantine does to other identities never shows in a plan. Three cases
are worth knowing:

- **Auto-quarantine got there first.** Declaring an identity it has already
  quarantined adopts it. From then on destroying the resource releases it, and
  auto-quarantine takes it again at its next run if it is still unused.
- **Someone releases a declared identity.** A release from the console, or an
  approved request to bring the identity back, removes it from state at the
  next refresh. The plan then shows the resource being created, and applying
  quarantines the identity again. Read the plan: to let the release stand,
  remove the identity from the configuration.
- **Listing what the platform holds.** `sonrai_quarantined_identities` is read
  fresh on every run and keeps nothing between them. Do not feed its
  `identities` into `sonrai_quarantined_identity` with `for_each`: every
  identity auto-quarantine adds would become a resource, and each one it or
  anyone else releases would show as a resource to destroy.

Use this resource for identities that must stay locked whatever their usage,
and leave the unused population to auto-quarantine.

### `sonrai_zombie_quarantine`

Quarantines every unused user and role under an account, organizational unit or
root in one step. It is the console's *Quarantine all*. AWS and GCP.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. Forces replacement. |
| `resource_id` | string | required | Account id, organizational unit id, or the root's own id. Forces replacement. |
| `days_since_last_used` | number | optional | Days unused before an identity is quarantined. Defaults to the organization's `zombie_threshold_days` each time it runs. Changing it runs it again. |
| `triggers` | map(string) | optional | Arbitrary values; a change to any quarantines the unused identities again. |
| `release_on_destroy` | bool | optional | Whether destroy releases everything quarantined under the scope. Defaults to false. |
| `scope` | string | computed | Canonical scope path `resource_id` resolved to. |
| `quarantined_count` | number | computed | How many more identities were in quarantine under the scope after the last run than before it. |

```hcl
resource "sonrai_zombie_quarantine" "sandbox" {
  root_scope  = "aws/r-abcd"
  resource_id = "ou-ab12-cdef3456"

  triggers = {
    run = var.quarantine_run
  }
}
```

This is the console's *Quarantine all*, run once. It is not a standing rule.
It quarantines what is unused when it runs, and an identity that goes unused
later is not covered until it runs again. To have the platform keep quarantining by itself, set
`auto_quarantine_enabled` at the scope with `sonrai_cpf_config`; a scope with
that on has no need of this resource.

Like `sonrai_quarantined_identity`, it is applied directly and needs no
submission, and in AWS it needs at least one control deployed first.

The resource keeps no list of what it quarantined, so there is nothing in state
to drift. `sonrai_quarantined_identities` lists what is quarantined under the
scope, and `quarantined_count` says how many the last run added. The provider
counts what is in quarantine under the scope before the run and again once
the platform has applied it, and records the difference; it does not record
the number the platform says it took on, and warns when fewer were added than
that. Zero is normal: it means nothing was unused, or everything unused was
already quarantined.

Destroying the resource leaves every identity in
quarantine. With `release_on_destroy = true` it instead releases **everything**
quarantined under the scope, whoever quarantined it: from the console, by
auto-quarantine, or by a `sonrai_quarantined_identity`. One of those
quarantines its identity again on its next apply, so do not point a releasing
resource at a scope whose identities other resources hold.

The destroy lists what is quarantined under the scope, releases exactly those
identities by id, and reads the scope back. It fails, keeping the resource in
state, if any of them is still quarantined. An identity quarantined while the
destroy runs is not released.

Large organizations should expect both directions to take hours. The platform
applies roughly ten identities a second, so 250,000 take five hours or more
to quarantine and longer to release. The release goes out 500 identities at a
time; if it is interrupted, what was already released stays released, and
running the destroy again carries on with the rest. Every other change under
the root scope waits while one of these transactions runs, so prefer one
resource per account or organizational unit to one at the root.

### `sonrai_cpf_config`

Sets one Cloud Permissions Firewall setting, for the whole organization or at
one scope.

| Attribute | Type | | |
|---|---|---|---|
| `key` | string | required | Key of the setting. Forces replacement. |
| `value` | string | required | Value, as a string, in the unit the platform stores. After a refresh, what the platform reports. |
| `root_scope` | string | optional | Cloud organization root scope, for a setting at a scope. Forces replacement. |
| `resource_id` | string | optional | Account id, organizational unit id, or the root's own id, for a setting at a scope. Forces replacement. |
| `scope` | string | computed | Canonical scope path `resource_id` resolved to. Empty for an organization-wide setting. |
| `label` | string | computed | The setting's name in the console. |
| `type` | string | computed | `boolean`, `integer` or `text`. |
| `unit` | string | computed | Unit `value` is in. Empty for a setting that has none. |
| `default_value` | string | computed | What applies when the setting is not set. |

```hcl
resource "sonrai_cpf_config" "zombie_threshold" {
  key   = "zombie_threshold_days"
  value = "60"
}

resource "sonrai_cpf_config" "sandbox_auto_quarantine" {
  key         = "auto_quarantine_enabled"
  value       = "true"
  root_scope  = "aws/r-abcd"
  resource_id = "ou-ab12-cdef3456"
}
```

Only settings the console offers can be set. The platform holds others, used
for internal tuning, and the provider neither lists nor changes them. Read
`sonrai_cpf_configs` for the settings available in your organization.

**Organization-wide** settings are the ones on the console's Settings screen.
Which ones those are is read from the platform, so a setting added to the
screen becomes available here without a provider release. A few settings on
that list are shown by the console only when a feature or a cloud is enabled
for the organization. The provider cannot see those conditions and accepts
them all.

**At a scope**, four settings can be set:

| Key | Type | Which scope wins | When no scope sets it |
|---|---|---|---|
| `auto_quarantine_enabled` | boolean | The topmost. It cannot be turned off beneath a scope that turns it on. | Off. |
| `auto_quarantine_days` | integer, days | The topmost, at or above the scope that turns auto-quarantine on. | The organization's `zombie_threshold_days`. |
| `max_jit_session_grant_period_hrs` | integer, hours | The closest. | The organization-wide setting of the same key. |
| `max_pond_session_grant_period_hrs` | integer, hours; `0` is no limit | The closest. | The organization-wide setting of the same key. |

`value` is always a string: `"true"` or `"false"` for a boolean, digits for a
number. Numbers are in the stored unit, which is not always the unit the
console displays. `pond_request_ttl_in_sec` takes seconds even though the
console shows hours; `sonrai_cpf_configs` reports both units. The value is
checked against the setting's type and limits while the plan is built.

A setting takes effect as soon as it is applied. Nothing is staged and no
submission is involved.

Destroying the resource returns an organization-wide setting to its default,
and removes what a scope sets so that it inherits again. Creating one over a
setting that already has a value simply sets it; there is no previous value to
restore.

Turning `auto_quarantine_enabled` on makes the platform quarantine unused
identities under the scope once a day. Like every quarantine it is applied
directly, and in AWS it does nothing until at least one control is deployed in
the organization. See
[Alongside auto-quarantine](#alongside-auto-quarantine) for how that sits with
identities declared in Terraform.

Organization-wide settings and the two maximums need a token that administers
the whole organization. A token that administers part of it can set the two
auto-quarantine settings within the scopes it holds, and is refused the rest.

Import with `key`, or `key@root_scope@resource_id` for a setting at a scope.

## Data sources

### `sonrai_scope`

Resolves a canonical scope path.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | |
| `resource_id` | string | required | |
| `entry_type` | string | optional | Narrows the search, such as `account`, `organizationalUnit`, `project`, `folder`, `subscription`, `managementGroup`. |
| `scope` | string | computed | |
| `name` | string | computed | |
| `cloud_type` | string | computed | |
| `parent_scope` | string | computed | |

Set `entry_type` when an id could name more than one kind of entry; otherwise
the matched type is reported back.

### `sonrai_suggested_exemptions`

Identities the platform would exempt when protecting a service, because they
recently used one of its sensitive permissions.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | |
| `resource_id` | string | required | Id of the account. |
| `control_key` | string | required | |
| `scope` | string | computed | Resolved scope path. |
| `identities` | set(string) | computed | Suggested non-SSO identities as full ARNs, for `exempt_identities`. |
| `sso_actor_ids` | set(string) | computed | Suggested SSO actor ids, for `exempt_sso_actor_ids`. |
| `suggestions` | list(object) | computed | Each suggestion with `name`, `is_sso`, `last_sensitive_used` and `last_sensitive_used_date`. |

The lookback window is an organization setting, so this set changes over time on
its own. Copy the values into configuration to keep exemptions stable; reference
`identities` directly to let them track the window, accepting that plans will
then show changes nobody made.

### `sonrai_entitlements`

AWS entitlements available at a scope: Identity Center permission sets,
account access roles and SAML roles. AWS only.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. |
| `resource_id` | string | required | Id of an account, organizational unit or the root to read entitlements at. |
| `scope` | string | computed | Scope path `resource_id` resolved to. |
| `type` | string | optional | Return only `AWS_PERMISSION_SET`, `AWS_ACCOUNT_ACCESS_ROLE` or `AWS_SAML_ROLE`. |
| `names` | set(string) | computed | Just the names. |
| `entitlements` | list(object) | computed | `name`, `type`, `labels`, `user_count`, `user_count_display`. |

`sonrai_jit_configuration` enrols by name, and a name matching nothing enrols
nothing without reporting an error, so read them here rather than copying them
out of the console.

```hcl
data "sonrai_entitlements" "account" {
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
}

resource "sonrai_jit_configuration" "account" {
  root_scope  = "aws/r-abcd"
  resource_id = "123456789012"
  deny_first  = true

  enrolled_entitlements = [
    for e in data.sonrai_entitlements.account.entitlements : {
      name = e.name
      type = e.type
    } if e.name != "AdministratorAccess"
  ]
}
```

`user_count` is how many identities reach the scope through the entitlement
today, which is usually what decides whether enrolling it is disruptive. It is
null where no count applies, as it does not for a SAML role assigned in the
identity provider — null is not zero, and `user_count_display` renders it as
`N/A`.

Entitlements are read for what `resource_id` names and everything beneath it. An entitlement that
qualifies as more than one type is reported as the more specific one, account
access role ahead of SAML role.

### `sonrai_deploy_account`

Resolves the account a root scope's CloudFormation template deploys into.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | |
| `account_id` | string | computed | Account to deploy into. |
| `delegated` | bool | computed | True when `account_id` is a delegated admin account. |
| `management_account_id` | string | computed | |
| `organization_id` | string | computed | |
| `onboarded` | bool | computed | |

Point AWS credentials at `account_id`. It is the delegated admin account where
one is configured, and the management account otherwise.

### `sonrai_control_transaction`

Reads a transaction, optionally waiting for a terminal status.

| Attribute | Type | | |
|---|---|---|---|
| `transaction_id` | string | required | |
| `wait_for` | string | optional | `COMPLETED`, `FAILED` or `CANCELED`. Omit to read once. |
| `wait_timeout` | string | optional | Go duration. Defaults to `30m`, maximum `24h`. |
| `root_scope` | string | computed | |
| `status` | string | computed | |
| `status_message` | string | computed | |
| `template_location` | string | computed | |

Reaching a terminal status other than `wait_for` is an error.

### `sonrai_custom_controls`

Lists the custom controls defined in the organization.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Selects the cloud, and the root scope `deployed_scopes` reports on. |
| `control_keys` | set(string) | computed | Just the keys. |
| `controls` | list(object) | computed | `control_key`, `title`, `description`, `cloud_type`, `permissions`, `deployed_scopes`, `deployed_resource_ids`. |

```hcl
data "sonrai_custom_controls" "all" {
  root_scope = "aws/r-abcd"
}

output "custom_controls_in_use" {
  value = {
    for c in data.sonrai_custom_controls.all.controls : c.control_key => c.deployed_scopes
    if length(c.deployed_scopes) > 0
  }
}
```

Custom controls belong to the whole organization, so the list includes ones
made in the console and by other configurations. `deployed_scopes` is where a
control is deployed under `root_scope`; a control staged at a scope and not yet
deployed is not listed. Use it to see what exists before defining a control,
and to find what still has to be detached before destroying one.
`deployed_resource_ids` holds the same places as cloud-native ids, in the same
order, ready to give a resource as `resource_id`.

### `sonrai_organization_policies`

Lists the organization policies Sonrai knows of in an AWS organization.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Root scope of the AWS organization. |
| `policies` | list(object) | computed | `id`, `name`, `description`, `policy_type`, `content`, `authored`, `managed`, `attached_scopes`, `attached_resource_ids`. |

```hcl
data "sonrai_organization_policies" "all" {
  root_scope = "aws/r-abcd"
}

output "managed_policies" {
  value = {
    for p in data.sonrai_organization_policies.all.policies : p.name => p.attached_scopes
    if p.managed
  }
}
```

The list covers the policies written in Sonrai and the service control and
resource control policies it discovered in AWS. `authored` is true for one
written in Sonrai, and only those can be imported into
`sonrai_organization_policy`. `managed` is true when Sonrai deploys the
policy; one that is not managed is still attached by AWS itself, and
`attached_scopes` reports where. An attachment that is staged and not yet
deployed is not listed. `attached_resource_ids` holds the same places as
cloud-native ids, in the same order, ready to give
`sonrai_organization_policy_attachment` as `resource_id`.

### `sonrai_third_parties`

Lists the third parties under a root scope, and the scope's third-party mode.
AWS only.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. |
| `resource_id` | string | optional | Account or organizational unit to narrow the list to. Omit for the whole root scope. |
| `scope` | string | computed | Scope path the list was read at. |
| `mode` | string | computed | `DEFAULT_GRANTED`, `DEFAULT_BLOCKED`, or `MIXED` when the accounts under the scope disagree. |
| `mode_pending` | bool | computed | True while a mode change under the scope is staged. |
| `third_party_ids` | set(string) | computed | Just the ids. |
| `third_parties` | list(object) | computed | `third_party_id`, `name`, `status`, `pending`, `source`, `display_only`, `account_ids`. |

```hcl
data "sonrai_third_parties" "org" {
  root_scope = "aws/r-abcd"
}

output "blocked_third_parties" {
  value = [
    for tp in data.sonrai_third_parties.org.third_parties : tp.name
    if tp.status == "BLOCKED"
  ]
}
```

A third party is listed where it has been seen reaching an account, or where
someone has granted or blocked it. `status` is `GRANTED`, `BLOCKED`, or
`MIXED` when the accounts under the scope disagree, and already counts a
staged change; `pending` says whether one is outstanding. `account_ids` are
the third party's own cloud accounts.

### `sonrai_quarantined_identities`

Lists the identities in quarantine under a root scope, and the quarantines and
releases staged there. AWS and GCP.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | Cloud organization root scope. |
| `resource_id` | string | optional | Account or organizational unit to narrow the list to. Omit for the whole root scope. |
| `scope` | string | computed | Scope path the list was read at. |
| `identities` | list(string) | computed | Just the ids of the quarantined identities, sorted: ARNs in AWS. |
| `quarantined` | list(object) | computed | `identity`, `name`, `resource_id`, `scope`, `quarantined_on`, `quarantined_by`, `quarantined_by_name`, `release_pending`. |
| `staged` | list(object) | computed | `identity`, `name`, `resource_id`, `scope`, `action`, `staged_by`, `deploying`. |

Everything listed is stored in the Terraform state: 250,000 identities make a
state file of about 150 MB. In a large organization, set `resource_id` to an
account or organizational unit.

```hcl
data "sonrai_quarantined_identities" "org" {
  root_scope = "aws/r-abcd"
}

output "quarantined" {
  value = data.sonrai_quarantined_identities.org.identities
}
```

`quarantined` holds every identity in quarantine, however it got there.
`staged` holds quarantines (`ADD`) and releases (`REMOVE`) that someone staged
in the console and has not applied; the provider itself stages none. A list too long to read in full fails the read. It
is never returned in part.

### `sonrai_cpf_configs`

Lists every setting `sonrai_cpf_config` can set.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | optional | Cloud organization root scope, to report the per-scope settings in effect at a scope. |
| `resource_id` | string | optional | Account, organizational unit or root to report them at. |
| `scope` | string | computed | Scope path `resource_id` resolved to. Empty when none was given. |
| `keys` | set(string) | computed | Just the keys of the organization-wide settings. |
| `configs` | list(object) | computed | `key`, `value`, `default_value`, `label`, `description`, `location`, `type`, `unit`, `display_unit`, `overridden`. |
| `scoped_overrides` | list(object) | computed | `key`, `value`, `root_scope`, `resource_id`, `scope`. |
| `scoped_configs` | list(object) | computed | `key`, `label`, `description`, `type`, `unit`, `default_value`, `fallback_key`, `value`, `source_scope`, `inherited`. |

```hcl
data "sonrai_cpf_configs" "all" {}

output "settings" {
  value = { for c in data.sonrai_cpf_configs.all.configs : c.key => c.value }
}
```

`configs` holds the organization-wide settings on the console's Settings
screen, with the value in effect. `unit` is the unit the value is stored in,
which is what `sonrai_cpf_config` takes; `display_unit` is the unit the console
shows when that differs. `overridden` is true where the value differs from the
default, which marks the settings someone has changed.

`scoped_overrides` holds every setting set at a scope anywhere in the
organization, with or without `root_scope` and `resource_id`. Each entry
carries the `root_scope` and `resource_id` a `sonrai_cpf_config` needs to
import it.

`scoped_configs` always holds the four settings that can be set at a scope.
With `root_scope` and `resource_id`, each also carries the `value` in effect at
that scope, the `source_scope` that sets it, and whether it is `inherited` from
above. An empty `source_scope` means no scope sets it, and the organization-wide
setting named by `fallback_key`, or the `default_value`, applies.

### `sonrai_pending_changes`

Lists what a submission under a root scope would deploy if it ran now.

| Attribute | Type | | |
|---|---|---|---|
| `root_scope` | string | required | |
| `total` | number | computed | Number of pending changes. |
| `changes` | list(object) | computed | `id`, `change_type`, `name`, `action`, `scope`, `resource_id`, `control_key`, `staged_by`, `identities`, `organization_wide`. |

```hcl
data "sonrai_pending_changes" "firewall" {
  root_scope = "aws/r-abcd"
}

check "nothing_unexpected_is_pending" {
  assert {
    condition     = data.sonrai_pending_changes.firewall.total == 0
    error_message = "${data.sonrai_pending_changes.firewall.total} change(s) are already pending."
  }
}
```

`organization_wide` is true for changes the platform queued for every
submitter: updates to known third party accounts, and edits to custom controls
and organization policies that are already deployed. The platform reports those
under the caller, so `staged_by` does not tell them apart.

It is read while planning, so it lists what was pending before this
configuration staged anything. Do not give it a `depends_on` on the controls:
that defers the read until they have staged, and it lists them too.

Prefer a `check` block to a `precondition` on the submission. A precondition
that requires nothing to be pending also blocks the apply that recovers from
one which staged its changes and then failed before submitting them.
