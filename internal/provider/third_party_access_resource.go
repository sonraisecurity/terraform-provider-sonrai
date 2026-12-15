package provider

import (
	"context"
	"fmt"
	"strings"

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

// Configuration spellings for the two things a third party can be declared.
const (
	thirdPartyAccessGranted = "granted"
	thirdPartyAccessBlocked = "blocked"
)

// A staged change in the opposite direction is withdrawn by the first request
// and the declared one staged by the second, so two is the most a change can
// take.
const thirdPartyAccessMaxAttempts = 2

var (
	_ resource.Resource                = (*thirdPartyAccessResource)(nil)
	_ resource.ResourceWithConfigure   = (*thirdPartyAccessResource)(nil)
	_ resource.ResourceWithImportState = (*thirdPartyAccessResource)(nil)
)

type thirdPartyAccessResource struct {
	api *client.Client
}

// NewThirdPartyAccessResource returns the sonrai_third_party_access resource.
func NewThirdPartyAccessResource() resource.Resource { return &thirdPartyAccessResource{} }

type thirdPartyAccessModel struct {
	ID             types.String `tfsdk:"id"`
	RootScope      types.String `tfsdk:"root_scope"`
	ResourceID     types.String `tfsdk:"resource_id"`
	ThirdPartyID   types.String `tfsdk:"third_party_id"`
	Access         types.String `tfsdk:"access"`
	PreviousAccess types.String `tfsdk:"previous_access"`
	Scope          types.String `tfsdk:"scope"`
	ThirdPartyName types.String `tfsdk:"third_party_name"`
	Pending        types.Bool   `tfsdk:"pending"`
	Revision       types.String `tfsdk:"revision"`
}

func (r *thirdPartyAccessResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_third_party_access"
}

func (r *thirdPartyAccessResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Grants or blocks one third party in one account.\n\n" +
			"A third party nobody has decided on gets whatever the account's mode gives it, which " +
			"`sonrai_third_party_mode` sets. This resource is the decision for one third party. The " +
			"third party does not have to have reached the account yet: in a `DEFAULT_GRANTED` " +
			"account, one can be blocked ahead of time.\n\n" +
			"A `DEFAULT_BLOCKED` account already blocks every third party nobody has granted. " +
			"Declaring `blocked` there for one that has not been seen in the account records nothing " +
			"on the platform and gives a warning, and the console does not list the third party at " +
			"that account. If the mode later changes to `DEFAULT_GRANTED`, the third party is " +
			"granted until the next plan and apply block it again.\n\n" +
			"Find third-party ids with the `sonrai_third_parties` data source.\n\n" +
			"Accounts only, like the service controls: a decision staged at an organizational unit " +
			"or root expands to the accounts present at the time and does not cover accounts added " +
			"later. Declaring per account -- typically with `for_each` over the account list -- " +
			"makes a new account show up as a planned change.\n\n" +
			"A third party that already has the declared access is adopted without staging " +
			"anything. Destroying the resource restores the access the third party had before it; " +
			"an imported decision has no such record and is left in place.\n\n" +
			"A mode change discards undeployed access changes on the accounts it touches. Where a " +
			"`sonrai_third_party_mode` covers this account, name it in `depends_on`.\n\n" +
			"AWS only for now.\n\n" +
			"Creating this resource *stages* the change. It takes effect only once the pending " +
			"changes for the containing root scope are submitted and deployed.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Identifier of the form `third_party_id@root_scope@resource_id`.",
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"root_scope": schema.StringAttribute{
				MarkdownDescription: "Cloud organization root scope, for example `aws/r-abcd`. " +
					"AWS only for now.",
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthAtMost(1024),
					stringvalidator.RegexMatches(awsScopePattern, "must be an aws/ scope; third-party controls are AWS only for now"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"resource_id": schema.StringAttribute{
				MarkdownDescription: "Cloud-native id of the account to grant or block the third party " +
					"in: an AWS account id. Organizational units and roots are not accepted; declare " +
					"the member accounts individually so accounts added later surface as planned changes.",
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 256),
					stringvalidator.RegexMatches(hierarchyResourceIDPattern,
						"must be a cloud resource id, not a scope path"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"third_party_id": schema.StringAttribute{
				MarkdownDescription: "Id of the third party, as `sonrai_third_parties` reports it.",
				Required:            true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 512),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"access": schema.StringAttribute{
				MarkdownDescription: "`granted` or `blocked`. After a refresh this holds what the " +
					"platform reports for the third party in this account.",
				Required: true,
				Validators: []validator.String{
					stringvalidator.OneOf(thirdPartyAccessGranted, thirdPartyAccessBlocked),
				},
			},
			"previous_access": schema.StringAttribute{
				MarkdownDescription: "The access the third party had before this resource changed it, " +
					"which is what destroying the resource restores. Empty for an imported decision.",
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"scope": schema.StringAttribute{
				MarkdownDescription: "Canonical scope path the account resolved to, recomputed on every read.",
				Computed:            true,
			},
			"third_party_name": schema.StringAttribute{
				MarkdownDescription: "Name the platform has for the third party.",
				Computed:            true,
			},
			"pending": schema.BoolAttribute{
				MarkdownDescription: "True while the third party has a staged change in this account " +
					"that has not been submitted and deployed.",
				Computed: true,
			},
			"revision": revisionAttribute(),
		},
	}
}

func (r *thirdPartyAccessResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if api := configureClient(req.ProviderData, &resp.Diagnostics); api != nil {
		r.api = api
	}
}

func (r *thirdPartyAccessResource) resolveScope(ctx context.Context, m *thirdPartyAccessModel) (string, error) {
	return resolveModelScope(ctx, r.api, m.RootScope, m.ResourceID, &m.Scope)
}

func (r *thirdPartyAccessResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan thirdPartyAccessModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	recorded, diags := r.apply(ctx, &plan)
	resp.Diagnostics.Append(diags...)
	if !recorded {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *thirdPartyAccessResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state thirdPartyAccessModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scope, err := r.resolveScope(ctx, &state)
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.Append(diagnoseResolveError(err)...)
		return
	}

	thirdPartyID := state.ThirdPartyID.ValueString()
	access, err := r.api.ThirdPartyAccess(ctx, scope, thirdPartyID)
	if err != nil {
		if isNotFound(err) {
			tflog.Info(ctx, "third party no longer exists, removing from state",
				map[string]any{"third_party_id": thirdPartyID, "scope": scope})
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.Append(diagnoseAPIError("Unable to read third-party access", err)...)
		return
	}
	if access.Status == "" {
		resp.Diagnostics.AddError(
			"Third-party access not reported",
			fmt.Sprintf("The platform returned no access state for %s at %s. The resource is left "+
				"in state untouched.", thirdPartyID, scope),
		)
		return
	}

	// A third party always has an access state, so one that no longer
	// matches is an edit to plan, not a resource that went away.
	state.ID = types.StringValue(thirdPartyAccessID(state))
	state.Access = types.StringValue(thirdPartyAccessFor(access.Status))
	state.ThirdPartyName = types.StringValue(access.Name)
	state.Pending = types.BoolValue(access.Pending)
	ensureRevision(&state.Revision)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *thirdPartyAccessResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan thirdPartyAccessModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	recorded, diags := r.apply(ctx, &plan)
	resp.Diagnostics.Append(diags...)
	if !recorded {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *thirdPartyAccessResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state thirdPartyAccessModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scope, err := r.resolveScope(ctx, &state)
	if err != nil {
		if isNotFound(err) {
			return
		}
		resp.Diagnostics.Append(diagnoseResolveError(err)...)
		return
	}

	thirdPartyID := state.ThirdPartyID.ValueString()
	current, err := r.api.ThirdPartyAccess(ctx, scope, thirdPartyID)
	if err != nil {
		if isNotFound(err) {
			return
		}
		resp.Diagnostics.Append(diagnoseAPIError("Unable to read third-party access", err)...)
		return
	}

	declared := state.Access.ValueString()
	previous := state.PreviousAccess.ValueString()
	reading := thirdPartyAccessFor(current.Status)

	switch thirdPartyRestoreAction(declared, previous, reading, isSettableThirdPartyAccess(previous)) {
	case thirdPartyRestoreDrift:
		resp.Diagnostics.AddWarning(
			"Third-party access already changed outside Terraform",
			fmt.Sprintf("%s reads %s at %s, not %s, so nothing is restored. The platform is left as it is.",
				thirdPartyID, reading, scope, declared),
		)
	case thirdPartyRestoreUnrecorded:
		resp.Diagnostics.AddWarning(
			"Imported third-party decision left in place",
			fmt.Sprintf("The decision for %s at %s was imported, so there is no record of what it "+
				"replaced. It stays %s; declare the access you want instead of destroying this resource.",
				thirdPartyID, scope, declared),
		)
	case thirdPartyRestoreUnsettable:
		resp.Diagnostics.AddWarning(
			"Previous third-party access cannot be restored",
			fmt.Sprintf("%s was %s at %s before this resource, which is not something a third party "+
				"can be set to. It stays %s.", thirdPartyID, previous, scope, declared),
		)
	case thirdPartyRestoreStage:
		if _, _, err := r.stage(ctx, scope, thirdPartyID, previous, current); err != nil {
			resp.Diagnostics.Append(diagnoseAPIError("Unable to restore third-party access", err)...)
			return
		}
		resp.Diagnostics.AddWarning(
			"Restoring third-party access is staged, not applied",
			fmt.Sprintf("%s has been staged to return to %s at %s. Where %s was already deployed it "+
				"stays in force until the pending changes for its root scope are submitted and "+
				"deployed, which a sonrai_control_submission covering that scope does later in this "+
				"same apply.", thirdPartyID, previous, scope, declared),
		)
	}
}

func (r *thirdPartyAccessResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	thirdPartyID, rootScope, resourceID, ok := splitThirdPartyAccessID(req.ID)
	if !ok {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			fmt.Sprintf("Expected %q, for example %q, but got %q.",
				"third_party_id"+importSeparator+"root_scope"+importSeparator+"resource_id",
				"2e32503e-0000-4000-8000-000000000000"+importSeparator+"aws/r-abcd"+importSeparator+"123456789012", req.ID),
		)
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("third_party_id"), thirdPartyID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("root_scope"), rootScope)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("resource_id"), resourceID)...)
	// Known and empty, not null: nothing is recorded to restore on destroy.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("previous_access"), "")...)
}

// splitThirdPartyAccessID splits from the right, because nothing promises a
// third-party id is free of the separator while a scope and a resource id are.
func splitThirdPartyAccessID(id string) (thirdPartyID, rootScope, resourceID string, ok bool) {
	last := strings.LastIndex(id, importSeparator)
	if last < 0 {
		return "", "", "", false
	}
	resourceID = id[last+1:]
	middle := strings.LastIndex(id[:last], importSeparator)
	if middle < 0 {
		return "", "", "", false
	}
	thirdPartyID, rootScope = id[:middle], id[middle+1:last]
	if thirdPartyID == "" || !awsScopePattern.MatchString(rootScope) || !hierarchyResourceIDPattern.MatchString(resourceID) {
		return "", "", "", false
	}
	return thirdPartyID, rootScope, resourceID, true
}

// apply stages the declared access unless the third party already has it.
//
// recorded reports whether m describes what the platform now holds.
func (r *thirdPartyAccessResource) apply(ctx context.Context, m *thirdPartyAccessModel) (recorded bool, diags diag.Diagnostics) {
	thirdPartyID := m.ThirdPartyID.ValueString()
	want := m.Access.ValueString()

	scope, err := r.resolveScope(ctx, m)
	if err != nil {
		diags.Append(diagnoseResolveError(err)...)
		return false, diags
	}

	before, err := r.api.ThirdPartyAccess(ctx, scope, thirdPartyID)
	if err != nil {
		if isNotFound(err) {
			diags.AddAttributeError(
				path.Root("third_party_id"),
				"Third party not found",
				fmt.Sprintf("The organization has no third party with id %q. The sonrai_third_parties "+
					"data source lists the ids under a root scope.", thirdPartyID),
			)
			return false, diags
		}
		diags.Append(diagnoseAPIError("Unable to read third-party access", err)...)
		return false, diags
	}
	// The platform answers success for these and stages nothing.
	if before.DisplayOnly {
		diags.AddAttributeError(
			path.Root("third_party_id"),
			"Third party cannot be controlled",
			fmt.Sprintf("%s (%s) is listed for reference only. The platform does not grant or block it.",
				before.Name, thirdPartyID),
		)
		return false, diags
	}

	// Recorded once: an update that flips the access must still restore the
	// original on destroy.
	if m.PreviousAccess.IsNull() || m.PreviousAccess.IsUnknown() {
		m.PreviousAccess = types.StringValue(thirdPartyAccessFor(before.Status))
	}
	m.ID = types.StringValue(thirdPartyAccessID(*m))
	m.Revision = newRevision()
	m.ThirdPartyName = types.StringValue(before.Name)
	m.Pending = types.BoolValue(before.Pending)

	if thirdPartyAccessFor(before.Status) == want {
		diags.Append(blockedOnlyByModeWarning(scope, thirdPartyID, want, before)...)
		return true, diags
	}

	tflog.Info(ctx, "staging third-party access", map[string]any{
		"third_party_id": thirdPartyID, "scope": scope, "access": want,
	})
	after, unverified, err := r.stage(ctx, scope, thirdPartyID, want, before)
	if err != nil {
		diags.Append(diagnoseAPIError("Unable to set third-party access", err)...)
		// The change was sent and only the read-back was lost. Dropping the
		// record would lose previous_access with it.
		if unverified {
			m.Pending = types.BoolValue(true)
			return true, diags
		}
		return false, diags
	}
	m.Pending = types.BoolValue(after.Pending)
	// Blocking a third party whose grant was never deployed only withdraws
	// the grant, which leaves the mode as the one thing blocking it.
	diags.Append(blockedOnlyByModeWarning(scope, thirdPartyID, want, after)...)
	return true, diags
}

// stage sends the grant or block and reads it back until the third party
// reads want. It must only be called when it does not already: the platform
// withdraws a staged change that is requested a second time.
//
// unverified reports an error that left the outcome unknown: the request was
// accepted and the read-back failed.
func (r *thirdPartyAccessResource) stage(ctx context.Context, scope, thirdPartyID, want string, current *client.ThirdPartyAccess) (after *client.ThirdPartyAccess, unverified bool, err error) {
	for attempt := 0; attempt < thirdPartyAccessMaxAttempts; attempt++ {
		if want == thirdPartyAccessBlocked {
			err = r.api.DenyThirdParty(ctx, scope, thirdPartyID)
		} else {
			err = r.api.AllowThirdParty(ctx, scope, thirdPartyID)
		}
		if err != nil {
			return nil, false, err
		}
		current, err = r.api.ThirdPartyAccess(ctx, scope, thirdPartyID)
		if err != nil {
			return nil, true, fmt.Errorf("the change was sent, but reading it back failed: %w", err)
		}
		if thirdPartyAccessFor(current.Status) == want {
			return current, false, nil
		}
	}
	return nil, false, fmt.Errorf("the platform accepted the request to make %s %s at %s without recording it: "+
		"it still reads %s", thirdPartyID, want, scope, current.Status)
}

// blockedOnlyByMode reports whether a declared block is one the platform has
// no record of: it stores nothing for a block the account's mode already gives.
func blockedOnlyByMode(want string, access *client.ThirdPartyAccess) bool {
	return want == thirdPartyAccessBlocked && access.FromMode && access.Status == client.ThirdPartyBlocked
}

// blockedOnlyByModeWarning returns a warning when blockedOnlyByMode holds, and
// nothing otherwise. A staged mode blocks nothing until it is deployed, so the
// warning must not claim the third party is blocked yet.
func blockedOnlyByModeWarning(scope, thirdPartyID, want string, access *client.ThirdPartyAccess) (diags diag.Diagnostics) {
	if !blockedOnlyByMode(want, access) {
		return diags
	}
	summary := "Third party is blocked only by the account's mode"
	effect := fmt.Sprintf("where the %s mode already blocks it", client.ThirdPartyModeBlocked)
	if access.Pending {
		summary = "Third party will be blocked only by the account's mode"
		effect = fmt.Sprintf("where the staged %s mode will block it once it is submitted and deployed. "+
			"Until then it is not blocked", client.ThirdPartyModeBlocked)
	}
	diags.AddAttributeWarning(
		path.Root("access"),
		summary,
		fmt.Sprintf("%s (%s) has not been seen in %s, %s. No separate block was recorded, so the "+
			"console does not list it at that account, and it is blocked only while the account is in "+
			"that mode.", access.Name, thirdPartyID, scope, effect),
	)
	return diags
}

// thirdPartyAccessFor maps a reported status onto the configuration spelling.
// Anything else comes back lower-cased, so it matches neither declaration and
// plans as a change.
func thirdPartyAccessFor(status string) string {
	switch status {
	case client.ThirdPartyGranted:
		return thirdPartyAccessGranted
	case client.ThirdPartyBlocked:
		return thirdPartyAccessBlocked
	default:
		return strings.ToLower(status)
	}
}

func isSettableThirdPartyAccess(access string) bool {
	return access == thirdPartyAccessGranted || access == thirdPartyAccessBlocked
}

func thirdPartyAccessID(m thirdPartyAccessModel) string {
	return controlID(m.ThirdPartyID, m.RootScope, m.ResourceID)
}
