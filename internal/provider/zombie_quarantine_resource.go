package provider

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/sonraisecurity/terraform-provider-sonrai/internal/client"
)

// quarantineScopePattern matches the clouds the platform can quarantine in.
var quarantineScopePattern = regexp.MustCompile(`^(aws|gcp)/`)

const zombieThresholdSetting = "zombie_threshold_days"

var (
	_ resource.Resource               = (*zombieQuarantineResource)(nil)
	_ resource.ResourceWithConfigure  = (*zombieQuarantineResource)(nil)
	_ resource.ResourceWithModifyPlan = (*zombieQuarantineResource)(nil)
)

type zombieQuarantineResource struct {
	api *client.Client
}

// NewZombieQuarantineResource returns the sonrai_zombie_quarantine resource.
func NewZombieQuarantineResource() resource.Resource { return &zombieQuarantineResource{} }

type zombieQuarantineModel struct {
	ID                types.String `tfsdk:"id"`
	RootScope         types.String `tfsdk:"root_scope"`
	ResourceID        types.String `tfsdk:"resource_id"`
	DaysSinceLastUsed types.Int64  `tfsdk:"days_since_last_used"`
	Triggers          types.Map    `tfsdk:"triggers"`
	ReleaseOnDestroy  types.Bool   `tfsdk:"release_on_destroy"`
	Scope             types.String `tfsdk:"scope"`
	QuarantinedCount  types.Int64  `tfsdk:"quarantined_count"`
}

func (r *zombieQuarantineResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_zombie_quarantine"
}

func (r *zombieQuarantineResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Quarantines every unused user and role under an account, " +
			"organizational unit or root in one step. It is what the console's *Quarantine all* " +
			"does.\n\n" +
			"**It runs once and is not a standing rule.** It quarantines what is unused when it runs. " +
			"An identity that goes unused later is not covered until it runs again, which " +
			"changing `triggers` or `days_since_last_used` makes it do. To have the platform keep " +
			"quarantining unused identities by itself, set `auto_quarantine_enabled` at the scope " +
			"with `sonrai_cpf_config`.\n\n" +
			"The resource does not track which identities it quarantined. Use " +
			"`sonrai_quarantined_identities` to list them, and `sonrai_quarantined_identity` to " +
			"hold a particular identity in quarantine.\n\n" +
			"Destroying the resource leaves every identity in quarantine, " +
			"unless `release_on_destroy` is set.\n\n" +
			"**It is applied directly, not staged.** It needs no `sonrai_control_submission`: " +
			"the platform applies it in a transaction of its own, behind any already running for " +
			"the root scope, and the apply waits for it.\n\n" +
			"AWS enforces quarantine through the controls already deployed, so at least one " +
			"protected or disabled service must be deployed in the organization first. Until then " +
			"the platform refuses.\n\n" +
			"Applying it discards any other quarantine change the same Sonrai identity has " +
			"staged in the console and not yet deployed. AWS and GCP only.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Identifier of the form `root_scope@resource_id`.",
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"root_scope": schema.StringAttribute{
				MarkdownDescription: "Cloud organization root scope, for example `aws/r-abcd`.",
				Required:            true,
				Validators: []validator.String{
					stringvalidator.LengthAtMost(1024),
					stringvalidator.RegexMatches(quarantineScopePattern, "must be an aws/ or gcp/ scope; quarantine is not available in other clouds"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"resource_id": schema.StringAttribute{
				MarkdownDescription: "Cloud-native id of where to quarantine: an account such as " +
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
			"days_since_last_used": schema.Int64Attribute{
				MarkdownDescription: "How many days an identity must have gone unused to be " +
					"quarantined. Defaults to the organization's Zombie Threshold " +
					"(`zombie_threshold_days`) as it stands each time it runs, which is what " +
					"the console uses. Changing it quarantines the unused identities again.",
				Optional: true,
				Computed: true,
				Validators: []validator.Int64{
					int64validator.Between(1, 3650),
				},
			},
			"triggers": schema.MapAttribute{
				MarkdownDescription: "Arbitrary values that quarantine the unused identities again when any of " +
					"them changes.",
				ElementType: types.StringType,
				Optional:    true,
			},
			"release_on_destroy": schema.BoolAttribute{
				MarkdownDescription: "Whether destroying the resource releases what is quarantined " +
					"under the scope. Defaults to false. **When true, destroy releases every " +
					"quarantined identity under the scope**, including ones this resource never " +
					"quarantined: those quarantined from the console, by auto-quarantine, or by a " +
					"`sonrai_quarantined_identity`, which quarantines its identity again on the next " +
					"apply. The destroy lists what is quarantined under the scope, releases exactly " +
					"those identities, and fails if any is still quarantined afterwards.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"scope": schema.StringAttribute{
				MarkdownDescription: "Canonical scope path `resource_id` resolved to, recomputed on every read.",
				Computed:            true,
			},
			"quarantined_count": schema.Int64Attribute{
				MarkdownDescription: "How many more identities were in quarantine under the scope " +
					"after the last run than before it, read back once the platform had applied " +
					"it. Zero when nothing under the scope was unused, or everything unused " +
					"was already quarantined.",
				Computed: true,
			},
		},
	}
}

func (r *zombieQuarantineResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if api := configureClient(req.ProviderData, &resp.Diagnostics); api != nil {
		r.api = api
	}
}

func (r *zombieQuarantineResource) resolve(ctx context.Context, m *zombieQuarantineModel) (string, error) {
	scope, err := scopeByID(ctx, r.api, m.RootScope, m.ResourceID)
	if err != nil {
		return "", err
	}
	m.Scope = types.StringValue(scope)
	m.ID = types.StringValue(m.RootScope.ValueString() + importSeparator + m.ResourceID.ValueString())
	return scope, nil
}

func (r *zombieQuarantineResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config zombieQuarantineModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(r.quarantineAll(ctx, &plan, config.DaysSinceLastUsed)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *zombieQuarantineResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state zombieQuarantineModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Only the scope is refreshed. What a run quarantined is not tracked,
	// so there is nothing else whose drift could be read.
	if _, err := r.resolve(ctx, &state); err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.Append(diagnoseScopeByID(state.RootScope, state.ResourceID, err)...)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *zombieQuarantineResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, config zombieQuarantineModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if !zombieRunNeeded(state, plan, config.DaysSinceLastUsed) {
		// Only release_on_destroy changed, which describes nothing on the
		// platform.
		plan.ID = state.ID
		plan.Scope = state.Scope
		plan.DaysSinceLastUsed = state.DaysSinceLastUsed
		plan.QuarantinedCount = state.QuarantinedCount
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		return
	}

	resp.Diagnostics.Append(r.quarantineAll(ctx, &plan, config.DaysSinceLastUsed)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// ModifyPlan keeps what the last run recorded when an update will not run
// another, so a plan that only flips release_on_destroy shows only that.
func (r *zombieQuarantineResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return
	}
	var plan, state, config zombieQuarantineModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !plan.RootScope.Equal(state.RootScope) || !plan.ResourceID.Equal(state.ResourceID) ||
		state.DaysSinceLastUsed.IsNull() ||
		config.DaysSinceLastUsed.IsUnknown() || zombieRunNeeded(state, plan, config.DaysSinceLastUsed) {
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("days_since_last_used"), state.DaysSinceLastUsed)...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("quarantined_count"), state.QuarantinedCount)...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("scope"), state.Scope)...)
}

// zombieRunNeeded reports whether an update changes what gets quarantined, as
// opposed to only what destroy does.
func zombieRunNeeded(state, plan zombieQuarantineModel, configuredDays types.Int64) bool {
	if !plan.Triggers.Equal(state.Triggers) {
		return true
	}
	return !configuredDays.IsNull() && !configuredDays.Equal(state.DaysSinceLastUsed)
}

func (r *zombieQuarantineResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state zombieQuarantineModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !state.ReleaseOnDestroy.ValueBool() {
		tflog.Info(ctx, "removing the resource from state; nothing is released")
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

	tflog.Warn(ctx, "releasing every quarantined identity", map[string]any{"scope": scope})
	release, err := r.api.ReleaseQuarantinedUnder(ctx, state.RootScope.ValueString(), scope, quarantineChangeTimeout)
	resp.Diagnostics.Append(zombieReleaseDiagnostics(scope, release, err)...)
}

// zombieReleaseDiagnostics reports a release under scope that did not finish
// or left identities behind. Either keeps the resource in state, so the next
// destroy tries again.
func zombieReleaseDiagnostics(scope string, release *client.QuarantineRelease, err error) diag.Diagnostics {
	var diags diag.Diagnostics
	if err != nil {
		detail := fmt.Sprintf("The identities under %s were not all released: %s", scope, err)
		if release != nil && len(release.TransactionIDs) > 0 {
			detail += fmt.Sprintf("\n\nThe platform accepted part of the release, in transaction %s. "+
				"Run terraform destroy again: it releases whatever is still quarantined under the scope.",
				strings.Join(release.TransactionIDs, ", "))
		}
		diags.AddError("Unable to release the identities from quarantine", detail)
		return diags
	}
	if len(release.Remaining) > 0 {
		diags.AddError(
			"Identities are still quarantined",
			fmt.Sprintf("The platform reported the release of %d identities under %s as done, and %d "+
				"of them are still in quarantine, %s among them. Run terraform destroy again.",
				release.Found, scope, len(release.Remaining), release.Remaining[0].ResourceID),
		)
	}
	return diags
}

// quarantineAll quarantines everything unused under the scope and records the result
// on m.
func (r *zombieQuarantineResource) quarantineAll(ctx context.Context, m *zombieQuarantineModel, configuredDays types.Int64) diag.Diagnostics {
	var diags diag.Diagnostics

	scope, err := r.resolve(ctx, m)
	if err != nil {
		diags.Append(diagnoseScopeByID(m.RootScope, m.ResourceID, err)...)
		return diags
	}

	days := configuredDays.ValueInt64()
	if configuredDays.IsNull() || configuredDays.IsUnknown() {
		setting, err := r.api.CPFSetting(ctx, zombieThresholdSetting)
		if err != nil {
			diags.Append(diagnoseAPIError("Unable to read the organization's Zombie Threshold", err)...)
			return diags
		}
		days, err = strconv.ParseInt(setting.Value, 10, 64)
		if err != nil || days < 1 {
			diags.AddAttributeError(path.Root("days_since_last_used"),
				"The organization's Zombie Threshold is not usable",
				fmt.Sprintf("%s is %q, which is not a number of days. Set days_since_last_used.",
					zombieThresholdSetting, setting.Value))
			return diags
		}
	}

	before, err := r.api.QuarantinedCount(ctx, scope)
	if err != nil {
		diags.Append(diagnoseAPIError("Unable to read quarantine", err)...)
		return diags
	}

	tflog.Info(ctx, "quarantining unused identities", map[string]any{"scope": scope, "days": days})
	change, err := r.api.QuarantineZombies(ctx, scope, days)
	if err != nil {
		diags.Append(quarantineRefused("Unable to quarantine the unused identities", m.RootScope.ValueString(), err)...)
		return diags
	}
	outcome, err := r.api.WaitForQuarantineChange(ctx, change, quarantineAllTimeout(change.Count))
	if err != nil {
		diags.Append(quarantineNotConfirmed("quarantine", "the unused identities under "+scope, change, err))
		return diags
	}
	after, err := r.api.QuarantinedCount(ctx, scope)
	if err != nil {
		diags.Append(diagnoseAPIError("Unable to read quarantine back", err)...)
		return diags
	}

	added := zombiesAdded(before, after)
	if shortfall := quarantineAllShortfall(scope, change.Count, added, outcome); shortfall != nil {
		diags.Append(shortfall)
	}
	m.DaysSinceLastUsed = types.Int64Value(days)
	m.QuarantinedCount = types.Int64Value(int64(added))
	return diags
}

// quarantineAllTimeout is how long to wait for a transaction covering count
// identities. The platform applies them one after another, at around fourteen
// a second, so a large organization takes hours; this allows for a third of
// that rate on top of the wait for a turn.
func quarantineAllTimeout(count int) time.Duration {
	return quarantineChangeTimeout + time.Duration(count)*200*time.Millisecond
}

// zombiesAdded is how many more identities are in quarantine under the
// scope after a run than before it. The platform's own count is how many it
// took on, not how many it applied, so it is not what is recorded.
func zombiesAdded(before, after int) int {
	return max(after-before, 0)
}

// quarantineAllShortfall warns when fewer identities ended up in quarantine than the
// platform took on. It is a warning: the run happened, and what it left out may
// be an identity released again in the meantime.
func quarantineAllShortfall(scope string, submitted, added int, outcome string) diag.Diagnostic {
	if added >= submitted {
		return nil
	}
	return diag.NewWarningDiagnostic(
		"Fewer identities were quarantined than the platform took on",
		fmt.Sprintf("The platform took on %d unused identities under %s, and %d more are in quarantine "+
			"than before it ran. quarantined_count records the %d. The platform reports success for "+
			"an identity it then cannot quarantine.%s",
			submitted, scope, added, added, quarantineOutcome(outcome)),
	)
}
