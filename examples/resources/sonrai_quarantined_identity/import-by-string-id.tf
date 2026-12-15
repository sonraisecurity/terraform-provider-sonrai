# Import ID: identity@root_scope.
#
# Destroying an imported quarantine releases the identity, as it does for one
# this configuration created.
import {
  to = sonrai_quarantined_identity.old_deployer
  id = "arn:aws:iam::123456789012:role/OldDeployer@aws/r-abcd"
}
