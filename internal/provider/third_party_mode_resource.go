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

var (
	_ resource.Resource                = (*thirdPartyModeResource)(nil)
	_ resource.ResourceWithConfigure   = (*thirdPartyModeResource)(nil)
	_ resource.ResourceWithImportState = (*thirdPartyModeResource)(nil)
)

type thirdPartyModeResource struct {
	api *client.Client
}

// NewThirdPartyModeResource returns the sonrai_third_party_mode resource.
func NewThirdPartyModeResource() resource.Resource { return &thirdPartyModeResource{} }

type thirdPartyModeModel struct {
	ID           types.String `tfsdk:"id"`
	RootScope    types.String `tfsdk:"root_scope"`
	ResourceID   types.String `tfsdk:"resource_id"`
	Mode         types.String `tfsdk:"mode"`
	PreviousMode types.String `tfsdk:"previous_mode"`
	Scope        types.String `tfsdk:"scope"`
	Pending      types.Bool   `tfsdk:"pending"`
	Revision     types.String `tfsdk:"revision"`
}

func (r *thirdPartyModeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_third_party_mode"
}

func (r *thirdPartyModeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Sets what an account, organizational unit or root does with third " +
			"parties nobody has decided on: grant them access, or block them.\n\n" +
			"The mode is the default, not a sweep. Switching it keeps the access every third party " +
			"already known at the scope has today, and changes what happens to one that turns up " +
			"later. Use `sonrai_third_party_access` to grant or block a particular third party.\n\n" +
			"Organizational units and roots are accepted. The mode is set on the accounts beneath " +
			"the scope at the time, so an account that joins later keeps the platform default of " +
			"`DEFAULT_GRANTED`. The scope then reads `MIXED`, which the next plan shows as a change " +
			"and the next apply corrects.\n\n" +
			"For the same reason, a mode declared at a scope owns every account beneath it. Do not " +
			"declare a different mode on an account or organizational unit inside it: each resource " +
			"would read the other's change as drift and undo it. Where accounts differ, declare the " +
			"mode per account instead.\n\n" +
			"A scope that already has the declared mode is adopted without staging anything. " +
			"Destroying the resource restores the mode the scope had before it; an imported mode " +
			"has no such record and is left in place.\n\n" +
			"~> **Switching the mode discards undeployed third-party access changes** staged by " +
			"the same identity on the accounts it touches. Give every `sonrai_third_party_access` " +
			"under the scope a `depends_on` naming this resource, so access is staged after the " +
			"mode and not wiped by it.\n\n" +
			"AWS only for now.\n\n" +
			"Creating this resource *stages* the change. It takes effect only once the pending " +
			"changes for the containing root scope are submitted and deployed.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Identifier of the form `root_scope@resource_id`.",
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
				MarkdownDescription: "Cloud-native id of what to set the mode at: an account such as " +
					"`123456789012`, an organizational unit such as `ou-ab12-cdef3456`, or the root " +
					"itself, such as `r-abcd`. Give ids bare.",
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
			"mode": schema.StringAttribute{
				MarkdownDescription: "`DEFAULT_GRANTED` to grant access to third parties nobody has " +
					"decided on, or `DEFAULT_BLOCKED` to block them. After a refresh this holds what " +
					"the platform reports, which is `MIXED` when the accounts under the scope disagree.",
				Required: true,
				Validators: []validator.String{
					stringvalidator.OneOf(client.ThirdPartyModeGranted, client.ThirdPartyModeBlocked),
				},
			},
			"previous_mode": schema.StringAttribute{
				MarkdownDescription: "The mode the scope had before this resource changed it, which " +
					"is what destroying the resource restores. Empty for an imported mode.",
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"scope": schema.StringAttribute{
				MarkdownDescription: "Canonical scope path `resource_id` resolved to, recomputed on every read.",
				Computed:            true,
			},
			"pending": schema.BoolAttribute{
				MarkdownDescription: "True while the scope has a staged mode change that has not been " +
					"submitted and deployed.",
				Computed: true,
			},
			"revision": revisionAttribute(),
		},
	}
}

func (r *thirdPartyModeResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if api := configureClient(req.ProviderData, &resp.Diagnostics); api != nil {
		r.api = api
	}
}

func (r *thirdPartyModeResource) resolve(ctx context.Context, m *thirdPartyModeModel) (string, error) {
	scope, err := scopeByID(ctx, r.api, m.RootScope, m.ResourceID)
	if err != nil {
		return "", err
	}
	m.Scope = types.StringValue(scope)
	return scope, nil
}

func (r *thirdPartyModeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan thirdPartyModeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	recorded, diags := r.apply(ctx, &plan)
	resp.Diagnostics.Append(diags...)
	if !recorded {
		return
	}
	// Saved even when the read-back failed: the change is staged, and losing
	// the record would leave a mode Terraform does not know it set.
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *thirdPartyModeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state thirdPartyModeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scope, err := r.resolve(ctx, &state)
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.Append(diagnoseScopeByID(state.RootScope, state.ResourceID, err)...)
		return
	}

	mode, err := r.api.ThirdPartyMode(ctx, scope)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to read third-party mode", err)...)
		return
	}
	if mode.State == "" {
		resp.Diagnostics.AddError(
			"Third-party mode not reported",
			fmt.Sprintf("The platform returned no third-party mode for %s. The resource is left in "+
				"state untouched.", scope),
		)
		return
	}

	// A scope always has a mode, so one that no longer matches is an edit to
	// plan, not a resource that went away.
	state.ID = types.StringValue(thirdPartyModeID(state))
	state.Mode = types.StringValue(mode.State)
	state.Pending = types.BoolValue(mode.Pending)
	ensureRevision(&state.Revision)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *thirdPartyModeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan thirdPartyModeModel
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

func (r *thirdPartyModeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state thirdPartyModeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scope, err := r.resolve(ctx, &state)
	if err != nil {
		if isNotFound(err) {
			return
		}
		resp.Diagnostics.Append(diagnoseScopeByID(state.RootScope, state.ResourceID, err)...)
		return
	}

	current, err := r.api.ThirdPartyMode(ctx, scope)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to read third-party mode", err)...)
		return
	}

	declared := state.Mode.ValueString()
	previous := state.PreviousMode.ValueString()

	switch thirdPartyRestoreAction(declared, previous, current.State, isSettableThirdPartyMode(previous)) {
	case thirdPartyRestoreDrift:
		resp.Diagnostics.AddWarning(
			"Third-party mode already changed outside Terraform",
			fmt.Sprintf("%s reads %s, not %s, so nothing is restored. The platform is left as it is.",
				scope, current.State, declared),
		)
	case thirdPartyRestoreUnrecorded:
		resp.Diagnostics.AddWarning(
			"Imported third-party mode left in place",
			fmt.Sprintf("The mode at %s was imported, so there is no record of what it replaced. It "+
				"stays %s; declare the mode you want instead of destroying this resource.", scope, declared),
		)
	case thirdPartyRestoreUnsettable:
		resp.Diagnostics.AddWarning(
			"Previous third-party mode cannot be restored",
			fmt.Sprintf("%s was %s before this resource, which is not a mode a scope can be set to. "+
				"It stays %s.", scope, previous, declared),
		)
	case thirdPartyRestoreStage:
		if err := r.api.SetThirdPartyMode(ctx, scope, previous); err != nil {
			resp.Diagnostics.Append(diagnoseAPIError("Unable to restore the third-party mode", err)...)
			return
		}
		resp.Diagnostics.AddWarning(
			"Restoring the third-party mode is staged, not applied",
			fmt.Sprintf("%s has been staged to return to %s. Where %s was already deployed it stays "+
				"in force until the pending changes for its root scope are submitted and deployed, "+
				"which a sonrai_control_submission covering that scope does later in this same apply.",
				scope, previous, declared),
		)
	}
}

func (r *thirdPartyModeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	rootScope, resourceID, ok := strings.Cut(req.ID, importSeparator)
	if !ok || !awsScopePattern.MatchString(rootScope) || !hierarchyResourceIDPattern.MatchString(resourceID) {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			fmt.Sprintf("Expected %q, for example %q, but got %q.",
				"root_scope"+importSeparator+"resource_id", "aws/r-abcd"+importSeparator+"123456789012", req.ID),
		)
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("root_scope"), rootScope)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("resource_id"), resourceID)...)
	// Known and empty, not null: nothing is recorded to restore on destroy.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("previous_mode"), "")...)
}

// apply stages the declared mode unless the scope already has it.
//
// recorded reports whether m describes what the platform now holds, so the
// caller can tell a refused change from one to save.
func (r *thirdPartyModeResource) apply(ctx context.Context, m *thirdPartyModeModel) (recorded bool, diags diag.Diagnostics) {
	want := m.Mode.ValueString()

	scope, err := r.resolve(ctx, m)
	if err != nil {
		diags.Append(diagnoseScopeByID(m.RootScope, m.ResourceID, err)...)
		return false, diags
	}

	before, err := r.api.ThirdPartyMode(ctx, scope)
	if err != nil {
		diags.Append(diagnoseAPIError("Unable to read third-party mode", err)...)
		return false, diags
	}

	// Recorded once: an update that flips the mode must still restore the
	// original on destroy.
	if m.PreviousMode.IsNull() || m.PreviousMode.IsUnknown() {
		m.PreviousMode = types.StringValue(before.State)
	}
	m.ID = types.StringValue(thirdPartyModeID(*m))
	m.Revision = newRevision()
	m.Pending = types.BoolValue(before.Pending)

	if before.State == want {
		return true, diags
	}

	tflog.Info(ctx, "staging third-party mode", map[string]any{"scope": scope, "mode": want})
	if err := r.api.SetThirdPartyMode(ctx, scope, want); err != nil {
		diags.Append(diagnoseAPIError("Unable to set third-party mode", err)...)
		return false, diags
	}

	after, err := r.api.ThirdPartyMode(ctx, scope)
	if err != nil {
		m.Pending = types.BoolValue(true)
		diags.Append(diagnoseAPIError("Unable to read third-party mode back", err)...)
		return true, diags
	}
	// The platform answers success for a scope with no enrolled accounts
	// beneath it, having staged nothing.
	if after.State != want {
		diags.AddError(
			"Third-party mode was not staged",
			fmt.Sprintf("The platform accepted the request to set %s to %s without recording it: the "+
				"scope still reads %s. A scope with no accounts enrolled in the firewall beneath it "+
				"has nothing to set a mode on.", scope, want, after.State),
		)
		return false, diags
	}
	m.Pending = types.BoolValue(after.Pending)
	return true, diags
}

func thirdPartyModeID(m thirdPartyModeModel) string {
	return m.RootScope.ValueString() + importSeparator + m.ResourceID.ValueString()
}

func isSettableThirdPartyMode(mode string) bool {
	return mode == client.ThirdPartyModeGranted || mode == client.ThirdPartyModeBlocked
}

// What destroying a third-party resource does, decided by
// thirdPartyRestoreAction.
const (
	thirdPartyRestoreNothing    = "nothing"
	thirdPartyRestoreDrift      = "drift"
	thirdPartyRestoreUnrecorded = "unrecorded"
	thirdPartyRestoreUnsettable = "unsettable"
	thirdPartyRestoreStage      = "stage"
)

// thirdPartyRestoreAction decides what destroy does with the value recorded
// before the resource existed. It never stages anything on a guess: a block
// lifted because nobody recorded what preceded it would open access nobody
// asked for.
func thirdPartyRestoreAction(declared, previous, current string, previousSettable bool) string {
	switch {
	case current != declared:
		return thirdPartyRestoreDrift
	case previous == "":
		return thirdPartyRestoreUnrecorded
	case previous == declared:
		return thirdPartyRestoreNothing
	case !previousSettable:
		return thirdPartyRestoreUnsettable
	default:
		return thirdPartyRestoreStage
	}
}
