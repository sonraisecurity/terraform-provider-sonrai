# Import ID: identity@root_scope in AWS.
terraform import sonrai_quarantined_identity.old_deployer 'arn:aws:iam::123456789012:role/OldDeployer@aws/r-abcd'

# Import ID: identity@root_scope@resource_id in GCP.
terraform import sonrai_quarantined_identity.old_pipeline 'principal://iam.googleapis.com/projects/-/serviceAccounts/pipeline@my-project.iam.gserviceaccount.com@gcp/organizations|123456789012@my-project'
