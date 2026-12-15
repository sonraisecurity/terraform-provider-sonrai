package provider

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/sonraisecurity/terraform-provider-sonrai/internal/client"
)

var (
	_ resource.Resource                   = (*quarantinedIdentityResource)(nil)
	_ resource.ResourceWithConfigure      = (*quarantinedIdentityResource)(nil)
	_ resource.ResourceWithImportState    = (*quarantinedIdentityResource)(nil)
	_ resource.ResourceWithValidateConfig = (*quarantinedIdentityResource)(nil)
)

type quarantinedIdentityResource struct {
	api *client.Client
}

// NewQuarantinedIdentityResource returns the sonrai_quarantined_identity
// resource.
func NewQuarantinedIdentityResource() resource.Resource { return &quarantinedIdentityResource{} }

type quarantinedIdentityModel struct {
	ID            types.String `tfsdk:"id"`
	RootScope     types.String `tfsdk:"root_scope"`
	ResourceID    types.String `tfsdk:"resource_id"`
	Identity      types.String `tfsdk:"identity"`
	Scope         types.String `tfsdk:"scope"`
	Name          types.String `tfsdk:"name"`
	QuarantinedOn types.String `tfsdk:"quarantined_on"`
}

// How long create and destroy wait for the platform to apply the change. It
// queues behind any transaction already running for the root, and a submission
// waiting on its template to be deployed can hold that place for a long time.
const quarantineChangeTimeout = 30 * time.Minute

func (r *quarantinedIdentityResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_quarantined_identity"
}

func (r *quarantinedIdentityResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Puts one identity in quarantine, which denies it every action until it " +
			"is released: an IAM user or role in AWS, a service account in GCP.\n\n" +
			"Any user or role can be quarantined. It does not have to be one the platform lists as " +
			"unused. To quarantine everything unused under an account or organizational unit in one " +
			"step, use `sonrai_zombie_quarantine`.\n\n" +
			"In AWS, name the identity by its full ARN. The account is read from the ARN, so " +
			"`root_scope` is the only other thing to give. IAM Identity Center roles cannot be " +
			"quarantined.\n\n" +
			"In GCP, name it by its principal, and give the project in `resource_id`: a principal " +
			"does not say which project it lives in. The identity is quarantined in that project.\n\n" +
			"An identity that is already in quarantine is adopted as it is. Destroying the " +
			"resource releases the identity, including one it adopted.\n\n" +
			"An identity that an applied tag exemption protects is not quarantined by the platform, " +
			"and the apply fails saying so.\n\n" +
			"**The quarantine is applied directly, not staged.** Unlike the controls, it needs no " +
			"`sonrai_control_submission`: create returns once the identity is quarantined, and " +
			"destroy once it is released. The platform applies each change in a transaction of its " +
			"own, behind any already running for the root scope, and the apply waits for it.\n\n" +
			"AWS enforces quarantine through the controls already deployed, so at least one " +
			"protected or disabled service must be deployed in the organization first. Until then " +
			"the platform refuses. In a configuration that also deploys the first controls, give " +
			"this resource a `depends_on` naming what confirms the deployment.\n\n" +
			"Applying a quarantine change discards any other quarantine change the same Sonrai " +
			"identity has staged in the console and not yet deployed.\n\n" +
			"AWS and GCP.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Identifier of the form `identity@root_scope` in AWS, and " +
					"`identity@root_scope@resource_id` in GCP. It is the import id.",
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"root_scope": schema.StringAttribute{
				MarkdownDescription: "Cloud organization root scope, for example `aws/r-abcd` or " +
					"`gcp/organizations|123456789012`.",
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthAtMost(1024),
					stringvalidator.RegexMatches(quarantineScopePattern, "must be an aws/ or gcp/ scope; quarantine is not available in other clouds"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"identity": schema.StringAttribute{
				MarkdownDescription: "The identity's own id. In AWS, the full ARN of the IAM user or " +
					"role, such as `arn:aws:iam::123456789012:role/Example`. In GCP, the principal of " +
					"the service account, such as " +
					"`principal://iam.googleapis.com/projects/-/serviceAccounts/name@my-project.iam.gserviceaccount.com`. " +
					"Patterns, groups and GCP users are not accepted.",
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 2048),
					quarantineIdentityValidator{},
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"resource_id": schema.StringAttribute{
				MarkdownDescription: "Id of the account or project the identity is quarantined in. " +
					"In AWS it is read from the ARN when left out, and must match it when given. In " +
					"GCP it is required: the project id, such as `my-project`.",
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 256),
					stringvalidator.RegexMatches(hierarchyResourceIDPattern,
						"must be a cloud resource id, not a scope path"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					stringplanmodifier.RequiresReplace(),
				},
			},
			"scope": schema.StringAttribute{
				MarkdownDescription: "Canonical scope path of the identity's account, recomputed on every read.",
				Computed:            true,
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Name the platform lists the identity under.",
				Computed:            true,
			},
			"quarantined_on": schema.StringAttribute{
				MarkdownDescription: "When the identity went into quarantine, in RFC 3339.",
				Computed:            true,
			},
		},
	}
}

func (r *quarantinedIdentityResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if api := configureClient(req.ProviderData, &resp.Diagnostics); api != nil {
		r.api = api
	}
}

func (r *quarantinedIdentityResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config quarantinedIdentityModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if config.Identity.IsNull() || config.Identity.IsUnknown() ||
		config.RootScope.IsUnknown() || config.ResourceID.IsUnknown() {
		return
	}
	if err := checkQuarantineAddress(config.Identity.ValueString(), config.RootScope.ValueString(),
		config.ResourceID.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(path.Root(err.attribute), err.summary, err.detail)
	}
}

type quarantineAddressError struct {
	attribute, summary, detail string
}

// checkQuarantineAddress checks that identity, rootScope and resourceID agree
// with each other. An empty rootScope or resourceID is one not given.
func checkQuarantineAddress(identity, rootScope, resourceID string) *quarantineAddressError {
	info, err := client.ParseQuarantineIdentity(identity)
	if err != nil {
		// The identity's own validator reports this.
		return nil
	}
	if rootScope != "" && !strings.HasPrefix(rootScope, info.Cloud+"/") {
		return &quarantineAddressError{"root_scope", "Identity is not in this cloud",
			fmt.Sprintf("%s is a %s identity, and root_scope %q is in another cloud.",
				identity, strings.ToUpper(info.Cloud), rootScope)}
	}
	switch {
	case info.Cloud == client.QuarantineCloudGCP && resourceID == "":
		return &quarantineAddressError{"resource_id", "A GCP identity needs its project",
			fmt.Sprintf("%s does not say which project it lives in. Set resource_id to the project id.", identity)}
	case info.Cloud == client.QuarantineCloudAWS && resourceID != "" && resourceID != info.Account:
		return &quarantineAddressError{"resource_id", "Identity is not in this account",
			fmt.Sprintf("resource_id is %q, but %s is in account %s. Leave resource_id out to have it "+
				"read from the ARN.", resourceID, identity, info.Account)}
	}
	return nil
}

// target resolves the identity's account or project to its scope and records
// both on m.
func (r *quarantinedIdentityResource) target(ctx context.Context, m *quarantinedIdentityModel) (client.QuarantineTarget, error) {
	identity := m.Identity.ValueString()
	info, err := client.ParseQuarantineIdentity(identity)
	if err != nil {
		return client.QuarantineTarget{}, &resolveRejection{summary: "Identity cannot be quarantined", detail: err.Error()}
	}
	resourceID := ""
	if !m.ResourceID.IsNull() && !m.ResourceID.IsUnknown() {
		resourceID = m.ResourceID.ValueString()
	}
	if bad := checkQuarantineAddress(identity, m.RootScope.ValueString(), resourceID); bad != nil {
		return client.QuarantineTarget{}, &resolveRejection{summary: bad.summary, detail: bad.detail}
	}
	if info.Cloud == client.QuarantineCloudAWS {
		resourceID = info.Account
	}
	scope, err := resolveAccountScope(ctx, r.api, m.RootScope.ValueString(), resourceID)
	if err != nil {
		return client.QuarantineTarget{}, err
	}
	m.ResourceID = types.StringValue(resourceID)
	m.Scope = types.StringValue(scope)
	m.ID = types.StringValue(quarantinedIdentityID(*m))
	return client.QuarantineTarget{
		ResourceID: identity,
		// The platform keys an account the way the scope path spells it, which
		// for a GCP project is "projects|id" and not the bare id.
		Account: scopeResourceID(scope),
		Scope:   scope,
		Name:    info.Name,
	}, nil
}

func (r *quarantinedIdentityResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan quarantinedIdentityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	target, err := r.target(ctx, &plan)
	if err != nil {
		resp.Diagnostics.Append(diagnoseResolveError(err)...)
		return
	}
	rootScope := plan.RootScope.ValueString()

	state, err := r.api.QuarantineState(ctx, rootScope, target.ResourceID)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to read quarantine", err)...)
		return
	}

	switch quarantineCreateAction(state) {
	case quarantineCreateBusy:
		resp.Diagnostics.Append(quarantineBusy(target.ResourceID))
		return
	case quarantineCreateAdopt:
		if elsewhere := quarantinedElsewhere(state, target); elsewhere != "" {
			resp.Diagnostics.AddAttributeError(path.Root("resource_id"),
				"Identity is already quarantined somewhere else",
				fmt.Sprintf("%s is in quarantine at %s, not in %s. The platform holds an identity in "+
					"quarantine once for the whole organization, so it cannot be quarantined here as "+
					"well. Set resource_id to where it is quarantined, or release it there first.",
					target.ResourceID, elsewhere, plan.ResourceID.ValueString()))
			return
		}
	case quarantineCreateApply:
		tflog.Info(ctx, "quarantining identity", map[string]any{"identity": target.ResourceID, "scope": target.Scope})
		change, err := r.api.QuarantineIdentity(ctx, rootScope, target)
		if err != nil {
			resp.Diagnostics.Append(quarantineRefused("Unable to quarantine the identity", rootScope, err)...)
			return
		}
		outcome, err := r.api.WaitForQuarantineChange(ctx, change, quarantineChangeTimeout)
		if err != nil {
			resp.Diagnostics.Append(quarantineNotConfirmed("quarantine", target.ResourceID, change, err))
			return
		}
		state, err = r.api.QuarantineState(ctx, rootScope, target.ResourceID)
		if err != nil {
			resp.Diagnostics.Append(diagnoseAPIError("Unable to read quarantine back", err)...)
			return
		}
		if state.Quarantined == nil {
			resp.Diagnostics.Append(quarantineNotApplied(target, change, outcome))
			return
		}
	}

	applyQuarantineState(&plan, state)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *quarantinedIdentityResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state quarantinedIdentityModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	target, err := r.target(ctx, &state)
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.Append(diagnoseResolveError(err)...)
		return
	}

	current, err := r.api.QuarantineState(ctx, state.RootScope.ValueString(), target.ResourceID)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to read quarantine", err)...)
		return
	}
	// One quarantined in another project is not this resource's: see
	// quarantinedElsewhere.
	if current.Quarantined == nil || quarantinedElsewhere(current, target) != "" {
		tflog.Info(ctx, "identity is no longer quarantined, removing from state",
			map[string]any{"identity": target.ResourceID})
		resp.State.RemoveResource(ctx)
		return
	}

	applyQuarantineState(&state, current)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *quarantinedIdentityResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	// Every configurable attribute forces replacement, so nothing reaches the
	// platform from here.
	var plan, state quarantinedIdentityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *quarantinedIdentityResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state quarantinedIdentityModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// An account that left the hierarchy took its quarantines with it.
	target, err := r.target(ctx, &state)
	if err != nil {
		if isNotFound(err) {
			return
		}
		resp.Diagnostics.Append(diagnoseResolveError(err)...)
		return
	}
	rootScope := state.RootScope.ValueString()

	current, err := r.api.QuarantineState(ctx, rootScope, target.ResourceID)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to read quarantine", err)...)
		return
	}

	if quarantinedElsewhere(current, target) != "" {
		tflog.Info(ctx, "identity is quarantined in another project; nothing here to release",
			map[string]any{"identity": target.ResourceID})
		return
	}

	switch quarantineDeleteAction(current) {
	case quarantineDeleteNothing:
	case quarantineDeleteBusy:
		resp.Diagnostics.Append(quarantineBusy(target.ResourceID))
	case quarantineDeleteRelease:
		tflog.Info(ctx, "releasing identity from quarantine", map[string]any{"identity": target.ResourceID})
		change, err := r.api.ReleaseIdentity(ctx, rootScope, target)
		if err != nil {
			resp.Diagnostics.Append(diagnoseAPIError("Unable to release the identity from quarantine", err)...)
			return
		}
		outcome, err := r.api.WaitForQuarantineChange(ctx, change, quarantineChangeTimeout)
		if err != nil {
			resp.Diagnostics.Append(quarantineNotConfirmed("release", target.ResourceID, change, err))
			return
		}
		after, err := r.api.QuarantineState(ctx, rootScope, target.ResourceID)
		if err != nil {
			resp.Diagnostics.Append(diagnoseAPIError("Unable to read quarantine back", err)...)
			return
		}
		if after.Quarantined != nil {
			resp.Diagnostics.AddError(
				"Identity is still quarantined",
				fmt.Sprintf("The platform reported the release of %s as done, and the identity is still "+
					"in quarantine. Nothing was removed from state. Run terraform apply again.%s",
					target.ResourceID, quarantineOutcome(outcome)),
			)
		}
	}
}

func (r *quarantinedIdentityResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	identity, rootScope, resourceID, err := parseQuarantinedIdentityImportID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			fmt.Sprintf("Expected %q for AWS, for example %q, or %q for GCP, but got %q: %s.",
				"identity"+importSeparator+"root_scope",
				"arn:aws:iam::123456789012:role/Example"+importSeparator+"aws/r-abcd",
				"identity"+importSeparator+"root_scope"+importSeparator+"resource_id",
				req.ID, err),
		)
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), identity+importSeparator+rootScope)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("identity"), identity)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("root_scope"), rootScope)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("resource_id"), resourceID)...)
}

// parseQuarantinedIdentityImportID splits identity@root_scope, or
// identity@root_scope@resource_id. An identity may itself contain "@", so the
// id is parsed from the right, where neither a root scope nor an account or
// project id can.
func parseQuarantinedIdentityImportID(id string) (identity, rootScope, resourceID string, err error) {
	rest, last, ok := cutLast(id, importSeparator)
	if !ok {
		return "", "", "", fmt.Errorf("it has no %q", importSeparator)
	}
	identity, rootScope = rest, last
	if !quarantineScopePattern.MatchString(last) {
		resourceID = last
		identity, rootScope, ok = cutLast(rest, importSeparator)
		if !ok || !quarantineScopePattern.MatchString(rootScope) {
			return "", "", "", fmt.Errorf("it does not end in an aws/ or gcp/ root scope")
		}
		if !hierarchyResourceIDPattern.MatchString(resourceID) || strings.Contains(resourceID, "/") {
			return "", "", "", fmt.Errorf("%q is not an account or project id", resourceID)
		}
	}
	if strings.Count(rootScope, "/") != 1 {
		return "", "", "", fmt.Errorf("%q is a scope path, not a root scope", rootScope)
	}
	info, err := client.ParseQuarantineIdentity(identity)
	if err != nil {
		return "", "", "", err
	}
	if bad := checkQuarantineAddress(identity, rootScope, resourceID); bad != nil {
		return "", "", "", fmt.Errorf("%s", bad.detail)
	}
	if info.Cloud == client.QuarantineCloudAWS {
		resourceID = info.Account
	}
	return identity, rootScope, resourceID, nil
}

// quarantinedIdentityID is the id the resource can be imported by. An AWS ARN
// names its account; a GCP principal does not name its project, so the project
// is part of the id.
func quarantinedIdentityID(m quarantinedIdentityModel) string {
	id := m.Identity.ValueString() + importSeparator + m.RootScope.ValueString()
	if strings.HasPrefix(m.RootScope.ValueString(), "gcp/") {
		id += importSeparator + m.ResourceID.ValueString()
	}
	return id
}

// quarantinedElsewhere returns where the identity is quarantined when that is
// not the account or project the target names. The platform holds an identity
// once for the organization and finds it by id alone, so without this a GCP
// service account quarantined in one project would be adopted, and later
// released, by a resource declared for another.
func quarantinedElsewhere(state *client.QuarantineState, target client.QuarantineTarget) string {
	if state.Quarantined == nil || scopeResourceID(state.Quarantined.Scope) == target.Account {
		return ""
	}
	return state.Quarantined.Scope
}

func applyQuarantineState(m *quarantinedIdentityModel, state *client.QuarantineState) {
	m.QuarantinedOn = types.StringValue("")
	m.Name = types.StringValue("")
	if state.Quarantined != nil {
		m.Name = types.StringValue(state.Quarantined.Name)
		m.QuarantinedOn = types.StringValue(formatQuarantinedOn(state.Quarantined.QuarantinedOn))
	}
}

// formatQuarantinedOn renders the platform's milliseconds since the epoch.
func formatQuarantinedOn(millis int64) string {
	if millis <= 0 {
		return ""
	}
	return time.UnixMilli(millis).UTC().Format(time.RFC3339)
}

// What creating a quarantine does, decided by quarantineCreateAction.
const (
	quarantineCreateApply = "apply"
	quarantineCreateAdopt = "adopt"
	quarantineCreateBusy  = "busy"
)

func quarantineCreateAction(state *client.QuarantineState) string {
	switch {
	case state.Deploying():
		return quarantineCreateBusy
	case state.Quarantined != nil:
		return quarantineCreateAdopt
	default:
		return quarantineCreateApply
	}
}

// What destroying a quarantine does, decided by quarantineDeleteAction.
const (
	quarantineDeleteNothing = "nothing"
	quarantineDeleteRelease = "release"
	quarantineDeleteBusy    = "busy"
)

func quarantineDeleteAction(state *client.QuarantineState) string {
	switch {
	case state.Deploying():
		return quarantineDeleteBusy
	case state.Quarantined == nil:
		return quarantineDeleteNothing
	default:
		return quarantineDeleteRelease
	}
}

func quarantineBusy(identity string) diag.Diagnostic {
	return diag.NewErrorDiagnostic(
		"A quarantine change for this identity is being applied",
		fmt.Sprintf("A transaction is already applying a quarantine change for %s. Nothing was changed. "+
			"Run terraform apply again once it has finished.", identity),
	)
}

// quarantineRefused reports a quarantine the platform turned down. The platform
// answers an AWS quarantine with no controls deployed with an internal error
// that does not say so, so the likeliest cause is named here.
func quarantineRefused(summary, rootScope string, err error) diag.Diagnostics {
	diags := diagnoseAPIError(summary, err)
	if !awsScopePattern.MatchString(rootScope) || isNotFound(err) {
		return diags
	}
	diags.AddWarning(
		"Quarantine needs a deployed control",
		fmt.Sprintf("In AWS the platform refuses to quarantine anything until at least one service is "+
			"protected or disabled under %s and that change is deployed, and it reports the refusal as "+
			"an internal error. If nothing is deployed there yet, that is the cause: submit and deploy a "+
			"control first. Where the same configuration deploys the first controls, give the quarantine "+
			"a depends_on naming what confirms the deployment.", rootScope),
	)
	return diags
}

// quarantineNotConfirmed reports a change the platform accepted and whose
// transaction did not complete in time, or failed.
func quarantineNotConfirmed(verb, identity string, change *client.QuarantineChange, err error) diag.Diagnostic {
	return diag.NewErrorDiagnostic(
		fmt.Sprintf("The %s was accepted and has not been confirmed", verb),
		fmt.Sprintf("The platform accepted the %s of %s in transaction %s, which did not complete: %s.\n\n"+
			"A transaction waits behind any other running for the root scope, including a submission "+
			"whose template has not been deployed yet. Check the transaction with the "+
			"sonrai_control_transaction data source, then run terraform apply again: it picks up "+
			"whatever the platform did in the meantime.",
			verb, identity, change.TransactionID, err),
	)
}

// quarantineNotApplied reports a quarantine the platform accepted, completed
// and did not apply. It answers success in two such cases: an identity an
// applied tag exemption protects, which it skips before starting, and one the
// cloud rejects, which it says only in the completed transaction's message.
func quarantineNotApplied(target client.QuarantineTarget, change *client.QuarantineChange, outcome string) diag.Diagnostic {
	detail := fmt.Sprintf("The platform accepted the request to quarantine %s, reported it done, and "+
		"the identity is not in quarantine.", target.ResourceID)
	if change.Count == 0 {
		detail += " It skipped the identity, which is what it does for one an applied tag exemption protects."
	} else {
		detail += " The platform could not apply it, which is what happens for an identity it cannot quarantine."
	}
	detail += quarantineOutcome(outcome)
	if len(change.Messages) > 0 && change.Count == 0 {
		detail += "\n\nThe platform reported: " + strings.Join(change.Messages, "; ")
	}
	return diag.NewAttributeErrorDiagnostic(path.Root("identity"), "Identity was not quarantined", detail)
}

// quarantineOutcome quotes what the platform said on completing a transaction.
// The text comes from the platform and the cloud, so it is bounded.
func quarantineOutcome(outcome string) string {
	outcome = strings.TrimSpace(outcome)
	if outcome == "" || strings.EqualFold(outcome, "completed") {
		return ""
	}
	const limit = 1000
	if runes := []rune(outcome); len(runes) > limit {
		outcome = string(runes[:limit]) + "..."
	}
	return "\n\nThe transaction ended with: " + outcome
}

// quarantineIdentityValidator accepts only the exact id of one identity.
type quarantineIdentityValidator struct{}

func (quarantineIdentityValidator) Description(context.Context) string {
	return "must be the full ARN of an IAM user or role, or the principal of a GCP service account"
}

func (v quarantineIdentityValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (quarantineIdentityValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if _, err := client.ParseQuarantineIdentity(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Identity cannot be quarantined", err.Error())
	}
}
