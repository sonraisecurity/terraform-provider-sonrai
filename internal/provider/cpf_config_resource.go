package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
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

var cpfConfigKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,127}$`)

var (
	_ resource.Resource                     = (*cpfConfigResource)(nil)
	_ resource.ResourceWithConfigure        = (*cpfConfigResource)(nil)
	_ resource.ResourceWithImportState      = (*cpfConfigResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*cpfConfigResource)(nil)
	_ resource.ResourceWithConfigValidators = (*cpfConfigResource)(nil)
)

type cpfConfigResource struct {
	api *client.Client
}

// NewCPFConfigResource returns the sonrai_cpf_config resource.
func NewCPFConfigResource() resource.Resource { return &cpfConfigResource{} }

type cpfConfigModel struct {
	ID           types.String `tfsdk:"id"`
	Key          types.String `tfsdk:"key"`
	Value        types.String `tfsdk:"value"`
	RootScope    types.String `tfsdk:"root_scope"`
	ResourceID   types.String `tfsdk:"resource_id"`
	Scope        types.String `tfsdk:"scope"`
	Label        types.String `tfsdk:"label"`
	Type         types.String `tfsdk:"type"`
	Unit         types.String `tfsdk:"unit"`
	DefaultValue types.String `tfsdk:"default_value"`
}

// scoped reports whether m sets the key at one scope, as opposed to for the
// whole organization.
func (m cpfConfigModel) scoped() bool { return !m.ResourceID.IsNull() }

func (r *cpfConfigResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_cpf_config"
}

func (r *cpfConfigResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Sets one Cloud Permissions Firewall setting, for the whole " +
			"organization or at one scope.\n\n" +
			"Only the settings the console offers can be set. `sonrai_cpf_configs` lists them, " +
			"with the type, unit and current value of each.\n\n" +
			"**Organization-wide.** Give `key` and `value` alone. These are the settings on the " +
			"console's Settings screen.\n\n" +
			"**At a scope.** Add `root_scope` and `resource_id`. Four settings can be set this way: " +
			"`auto_quarantine_enabled`, `auto_quarantine_days`, `max_jit_session_grant_period_hrs` " +
			"and `max_pond_session_grant_period_hrs`. A scope that sets none inherits. The two " +
			"maximums are also organization-wide settings, and the organization-wide value applies " +
			"wherever no scope sets one.\n\n" +
			"`value` is always a string, in the unit the platform stores. That is not always the " +
			"unit the console displays: a setting stored in seconds takes seconds here even where " +
			"the console shows hours. `sonrai_cpf_configs` reports both.\n\n" +
			"A setting takes effect as soon as it is applied. Nothing is staged, and no " +
			"`sonrai_control_submission` is involved.\n\n" +
			"Destroying the resource returns an organization-wide setting to its default, and " +
			"removes what a scope sets so that it inherits again.\n\n" +
			"Organization-wide settings and the two maximums need a token that administers the " +
			"whole organization. A token that administers only part of it can set " +
			"`auto_quarantine_enabled` and `auto_quarantine_days` within the scopes it holds.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "`key` for an organization-wide setting, and " +
					"`key@root_scope@resource_id` for one at a scope.",
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"key": schema.StringAttribute{
				MarkdownDescription: "Key of the setting, such as `zombie_threshold_days`.",
				Required:            true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(cpfConfigKeyPattern, "must be a setting key in lower case, such as zombie_threshold_days"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"value": schema.StringAttribute{
				MarkdownDescription: "Value to set, as a string: `\"true\"` or `\"false\"` for a " +
					"boolean, digits for a number, in the unit the platform stores. After a refresh " +
					"this holds what the platform reports.",
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 1200),
				},
			},
			"root_scope": schema.StringAttribute{
				MarkdownDescription: "Cloud organization root scope, for example `aws/r-abcd`, when " +
					"setting the key at a scope. Leave it out for an organization-wide setting.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.LengthAtMost(1024),
					stringvalidator.RegexMatches(scopePattern, "must begin with the cloud type: aws/, gcp/ or azure/"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"resource_id": schema.StringAttribute{
				MarkdownDescription: "Cloud-native id of the scope to set the key at: an account such " +
					"as `123456789012`, an organizational unit such as `ou-ab12-cdef3456`, or the " +
					"root itself, such as `r-abcd`. Give ids bare. Leave it out for an " +
					"organization-wide setting.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 256),
					stringvalidator.RegexMatches(hierarchyResourceIDPattern,
						"must be a cloud resource id, not a scope path"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"scope": schema.StringAttribute{
				MarkdownDescription: "Canonical scope path `resource_id` resolved to, recomputed on " +
					"every read. Empty for an organization-wide setting.",
				Computed: true,
			},
			"label": schema.StringAttribute{
				MarkdownDescription: "The setting's name in the console.",
				Computed:            true,
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "`boolean`, `integer` or `text`.",
				Computed:            true,
			},
			"unit": schema.StringAttribute{
				MarkdownDescription: "Unit `value` is in: `seconds`, `minutes`, `hours` or `days`. " +
					"Empty for a setting that has none.",
				Computed: true,
			},
			"default_value": schema.StringAttribute{
				MarkdownDescription: "What applies when the setting is not set. Empty for a setting " +
					"at a scope that falls back to an organization-wide one.",
				Computed: true,
			},
		},
	}
}

func (r *cpfConfigResource) ConfigValidators(context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		resourcevalidator.RequiredTogether(path.MatchRoot("root_scope"), path.MatchRoot("resource_id")),
	}
}

func (r *cpfConfigResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if api := configureClient(req.ProviderData, &resp.Diagnostics); api != nil {
		r.api = api
	}
}

// cpfConfigDefinition is what the provider needs to know about a setting to
// validate and describe it, whichever of the two kinds it is.
type cpfConfigDefinition struct {
	label        string
	valueType    string
	unit         string
	defaultValue string
}

// definition looks up the setting m names, rejecting a key the console does
// not offer. The diagnostics it returns are the caller's to report.
func (r *cpfConfigResource) definition(ctx context.Context, m cpfConfigModel) (cpfConfigDefinition, diag.Diagnostics) {
	var diags diag.Diagnostics
	key := m.Key.ValueString()

	if m.scoped() {
		def, ok := client.ScopedCPFSettingDefinitionFor(key)
		if !ok {
			diags.AddAttributeError(path.Root("key"), "Not a setting that can be set at a scope",
				fmt.Sprintf("%q cannot be set at a scope. The settings that can are %s. Leave out "+
					"root_scope and resource_id to set an organization-wide setting.",
					key, strings.Join(scopedCPFSettingKeys(), ", ")))
			return cpfConfigDefinition{}, diags
		}
		return cpfConfigDefinition{
			label: def.Label, valueType: def.Type, unit: def.Unit, defaultValue: def.DefaultValue,
		}, diags
	}

	setting, err := r.api.CPFSetting(ctx, key)
	if err != nil {
		if isNotFound(err) {
			detail := fmt.Sprintf("%q is not one of the organization-wide settings the console's "+
				"Settings screen offers. The sonrai_cpf_configs data source lists the ones that are.", key)
			if _, scopedOnly := client.ScopedCPFSettingDefinitionFor(key); scopedOnly {
				detail = fmt.Sprintf("%q is set at a scope, not for the whole organization. Add "+
					"root_scope and resource_id.", key)
			}
			diags.AddAttributeError(path.Root("key"), "Not an available setting", detail)
			return cpfConfigDefinition{}, diags
		}
		diags.Append(diagnoseAPIError("Unable to read settings", err)...)
		return cpfConfigDefinition{}, diags
	}
	return cpfConfigDefinition{
		label: setting.Label, valueType: setting.Type, unit: setting.Unit, defaultValue: setting.DefaultValue,
	}, diags
}

func scopedCPFSettingKeys() []string {
	defs := client.ScopedCPFSettingDefinitions()
	keys := make([]string, 0, len(defs))
	for _, def := range defs {
		keys = append(keys, def.Key)
	}
	return keys
}

// ModifyPlan rejects an unavailable key or an unusable value while the plan is
// built, so neither is discovered part-way through an apply.
func (r *cpfConfigResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if r.api == nil || req.Plan.Raw.IsNull() {
		return
	}
	var plan cpfConfigModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.Key.IsUnknown() || plan.ResourceID.IsUnknown() || plan.RootScope.IsUnknown() {
		return
	}

	def, diags := r.definition(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() || plan.Value.IsUnknown() {
		return
	}
	if err := client.ValidateCPFValue(plan.Key.ValueString(), def.valueType, def.unit, plan.Value.ValueString(), plan.scoped()); err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("value"), "Value is not usable for this setting", err.Error())
	}
}

// resolve records the scope m is set at, which is empty for an
// organization-wide setting, along with its id.
func (r *cpfConfigResource) resolve(ctx context.Context, m *cpfConfigModel) (string, error) {
	if !m.scoped() {
		m.Scope = types.StringValue("")
		m.ID = types.StringValue(m.Key.ValueString())
		return "", nil
	}
	scope, err := scopeByID(ctx, r.api, m.RootScope, m.ResourceID)
	if err != nil {
		return "", err
	}
	m.Scope = types.StringValue(scope)
	m.ID = types.StringValue(m.Key.ValueString() + importSeparator + m.RootScope.ValueString() +
		importSeparator + m.ResourceID.ValueString())
	return scope, nil
}

func (r *cpfConfigResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan cpfConfigModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(r.set(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *cpfConfigResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan cpfConfigModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(r.set(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *cpfConfigResource) set(ctx context.Context, m *cpfConfigModel) diag.Diagnostics {
	def, diags := r.definition(ctx, *m)
	if diags.HasError() {
		return diags
	}
	scope, err := r.resolve(ctx, m)
	if err != nil {
		diags.Append(diagnoseScopeByID(m.RootScope, m.ResourceID, err)...)
		return diags
	}

	key, value := m.Key.ValueString(), m.Value.ValueString()
	// The value is left out of the log: a text setting is free-form.
	tflog.Info(ctx, "setting a firewall setting", map[string]any{"key": key, "scope": scope})
	if m.scoped() {
		err = r.api.SetScopedCPFSetting(ctx, scope, key, value)
	} else {
		err = r.api.SetCPFSetting(ctx, key, value)
	}
	if err != nil {
		diags.Append(diagnoseAPIError("Unable to set "+key, err)...)
		return diags
	}

	applyCPFDefinition(m, def)
	return diags
}

func (r *cpfConfigResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state cpfConfigModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	key := state.Key.ValueString()

	scope, err := r.resolve(ctx, &state)
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.Append(diagnoseScopeByID(state.RootScope, state.ResourceID, err)...)
		return
	}

	if !state.scoped() {
		setting, err := r.api.CPFSetting(ctx, key)
		if err != nil {
			// A setting the console stopped offering is no longer this
			// provider's to manage.
			if isNotFound(err) {
				tflog.Info(ctx, "setting is no longer offered, removing from state", map[string]any{"key": key})
				resp.State.RemoveResource(ctx)
				return
			}
			resp.Diagnostics.Append(diagnoseAPIError("Unable to read settings", err)...)
			return
		}
		state.Value = types.StringValue(setting.Value)
		applyCPFDefinition(&state, cpfConfigDefinition{
			label: setting.Label, valueType: setting.Type, unit: setting.Unit, defaultValue: setting.DefaultValue,
		})
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
		return
	}

	def, ok := client.ScopedCPFSettingDefinitionFor(key)
	if !ok {
		resp.State.RemoveResource(ctx)
		return
	}
	value, set, err := r.api.ScopedCPFOverride(ctx, scope, key)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to read "+key, err)...)
		return
	}
	if !set {
		// The platform stores nothing for a scope set to the setting's own
		// default, so no row is how that reads. For a setting with no default
		// of its own, no row means the scope no longer sets it.
		if def.DefaultValue == "" {
			tflog.Info(ctx, "scope no longer sets the setting, removing from state",
				map[string]any{"key": key, "scope": scope})
			resp.State.RemoveResource(ctx)
			return
		}
		value = def.DefaultValue
	}
	state.Value = types.StringValue(value)
	applyCPFDefinition(&state, cpfConfigDefinition{
		label: def.Label, valueType: def.Type, unit: def.Unit, defaultValue: def.DefaultValue,
	})
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *cpfConfigResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state cpfConfigModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	key := state.Key.ValueString()

	scope, err := r.resolve(ctx, &state)
	if err != nil {
		// A scope that left the hierarchy took its settings with it.
		if isNotFound(err) {
			return
		}
		resp.Diagnostics.Append(diagnoseScopeByID(state.RootScope, state.ResourceID, err)...)
		return
	}

	if state.scoped() {
		if err := r.api.ResetScopedCPFSetting(ctx, scope, key); err != nil {
			resp.Diagnostics.Append(diagnoseAPIError("Unable to remove "+key+" from the scope", err)...)
		}
		return
	}

	if err := r.api.ResetCPFSetting(ctx, key); err != nil {
		if isNotFound(err) {
			resp.Diagnostics.AddWarning(
				"Setting left as it is",
				fmt.Sprintf("%q is no longer one of the settings the console offers, so it was not "+
					"returned to its default. It keeps its current value.", key),
			)
			return
		}
		resp.Diagnostics.Append(diagnoseAPIError("Unable to return "+key+" to its default", err)...)
	}
}

func (r *cpfConfigResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	parts := strings.Split(req.ID, importSeparator)
	valid := (len(parts) == 1 || len(parts) == 3) && cpfConfigKeyPattern.MatchString(parts[0])
	if valid && len(parts) == 3 {
		valid = scopePattern.MatchString(parts[1]) && hierarchyResourceIDPattern.MatchString(parts[2])
	}
	if !valid {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			fmt.Sprintf("Expected %q for an organization-wide setting or %q for one at a scope, for "+
				"example %q or %q, but got %q.",
				"key", "key"+importSeparator+"root_scope"+importSeparator+"resource_id",
				"zombie_threshold_days",
				"auto_quarantine_enabled"+importSeparator+"aws/r-abcd"+importSeparator+"123456789012",
				req.ID),
		)
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("key"), parts[0])...)
	if len(parts) == 3 {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("root_scope"), parts[1])...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("resource_id"), parts[2])...)
	}
}

func applyCPFDefinition(m *cpfConfigModel, def cpfConfigDefinition) {
	m.Label = types.StringValue(def.label)
	m.Type = types.StringValue(def.valueType)
	m.Unit = types.StringValue(def.unit)
	m.DefaultValue = types.StringValue(def.defaultValue)
}
