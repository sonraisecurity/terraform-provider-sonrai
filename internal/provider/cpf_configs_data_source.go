package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/sonraisecurity/terraform-provider-sonrai/internal/client"
)

var (
	_ datasource.DataSource                     = (*cpfConfigsDataSource)(nil)
	_ datasource.DataSourceWithConfigure        = (*cpfConfigsDataSource)(nil)
	_ datasource.DataSourceWithConfigValidators = (*cpfConfigsDataSource)(nil)
)

type cpfConfigsDataSource struct {
	api *client.Client
}

// NewCPFConfigsDataSource returns the sonrai_cpf_configs data source.
func NewCPFConfigsDataSource() datasource.DataSource { return &cpfConfigsDataSource{} }

type cpfConfigsModel struct {
	ID            types.String `tfsdk:"id"`
	RootScope     types.String `tfsdk:"root_scope"`
	ResourceID    types.String `tfsdk:"resource_id"`
	Scope         types.String `tfsdk:"scope"`
	Keys          types.Set    `tfsdk:"keys"`
	Configs       types.List   `tfsdk:"configs"`
	ScopedConfigs types.List   `tfsdk:"scoped_configs"`
	Overrides     types.List   `tfsdk:"scoped_overrides"`
}

var cpfConfigAttrTypes = map[string]attr.Type{
	"key":           types.StringType,
	"value":         types.StringType,
	"default_value": types.StringType,
	"label":         types.StringType,
	"description":   types.StringType,
	"location":      types.StringType,
	"type":          types.StringType,
	"unit":          types.StringType,
	"display_unit":  types.StringType,
	"overridden":    types.BoolType,
}

var scopedCPFOverrideAttrTypes = map[string]attr.Type{
	"key":         types.StringType,
	"value":       types.StringType,
	"root_scope":  types.StringType,
	"resource_id": types.StringType,
	"scope":       types.StringType,
}

var scopedCPFConfigAttrTypes = map[string]attr.Type{
	"key":           types.StringType,
	"label":         types.StringType,
	"description":   types.StringType,
	"type":          types.StringType,
	"unit":          types.StringType,
	"default_value": types.StringType,
	"fallback_key":  types.StringType,
	"value":         types.StringType,
	"source_scope":  types.StringType,
	"inherited":     types.BoolType,
}

func (d *cpfConfigsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_cpf_configs"
}

func (d *cpfConfigsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists every Cloud Permissions Firewall setting `sonrai_cpf_config` " +
			"can set, with its type, unit and current value.\n\n" +
			"`configs` holds the organization-wide settings: the ones on the console's Settings " +
			"screen. The platform has other settings, which the console does not offer and this " +
			"provider does not expose.\n\n" +
			"`scoped_configs` holds the settings that can be set at a scope. Give `root_scope` and " +
			"`resource_id` to also see the value of each in effect at that scope, and which scope " +
			"it comes from.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The scope read at, or `organization` when none was given.",
				Computed:            true,
			},
			"root_scope": schema.StringAttribute{
				MarkdownDescription: "Cloud organization root scope, for example `aws/r-abcd`, to " +
					"report the per-scope settings in effect at a scope.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.LengthAtMost(1024),
					stringvalidator.RegexMatches(scopePattern, "must begin with the cloud type: aws/, gcp/ or azure/"),
				},
			},
			"resource_id": schema.StringAttribute{
				MarkdownDescription: "Cloud-native id of the account, organizational unit or root to " +
					"report the per-scope settings at, such as `123456789012`.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 256),
					stringvalidator.RegexMatches(hierarchyResourceIDPattern,
						"must be a cloud resource id, not a scope path"),
				},
			},
			"scope": schema.StringAttribute{
				MarkdownDescription: "Scope path `resource_id` resolved to. Empty when none was given.",
				Computed:            true,
			},
			"keys": schema.SetAttribute{
				MarkdownDescription: "Just the keys of the organization-wide settings.",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"configs": schema.ListNestedAttribute{
				MarkdownDescription: "Every organization-wide setting the console offers, sorted by key.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"key": schema.StringAttribute{
							MarkdownDescription: "Key to give `sonrai_cpf_config`.",
							Computed:            true,
						},
						"value": schema.StringAttribute{
							MarkdownDescription: "Value in effect: the one set, or the default when none is.",
							Computed:            true,
						},
						"default_value": schema.StringAttribute{Computed: true},
						"label": schema.StringAttribute{
							MarkdownDescription: "The setting's name in the console.",
							Computed:            true,
						},
						"description": schema.StringAttribute{Computed: true},
						"location": schema.StringAttribute{
							MarkdownDescription: "Where the console's Settings screen shows it.",
							Computed:            true,
						},
						"type": schema.StringAttribute{
							MarkdownDescription: "`boolean`, `integer` or `text`.",
							Computed:            true,
						},
						"unit": schema.StringAttribute{
							MarkdownDescription: "Unit the value is stored in, which is the unit " +
								"`sonrai_cpf_config` takes: `seconds`, `minutes`, `hours` or `days`. " +
								"Empty for a setting that has none.",
							Computed: true,
						},
						"display_unit": schema.StringAttribute{
							MarkdownDescription: "Unit the console displays the value in, when that " +
								"differs from `unit`. Empty otherwise.",
							Computed: true,
						},
						"overridden": schema.BoolAttribute{
							MarkdownDescription: "True when the value differs from the default: " +
								"someone has changed the setting. These are the ones worth " +
								"importing into `sonrai_cpf_config`.",
							Computed: true,
						},
					},
				},
			},
			"scoped_overrides": schema.ListNestedAttribute{
				MarkdownDescription: "Every setting set at a scope anywhere in the organization, " +
					"sorted by scope and key, whether or not `root_scope` and `resource_id` were " +
					"given. Each is something a `sonrai_cpf_config` can import.",
				Computed: true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"key":   schema.StringAttribute{Computed: true},
						"value": schema.StringAttribute{Computed: true},
						"root_scope": schema.StringAttribute{
							MarkdownDescription: "Root scope of the scope that sets it.",
							Computed:            true,
						},
						"resource_id": schema.StringAttribute{
							MarkdownDescription: "Cloud-native id of the scope that sets it.",
							Computed:            true,
						},
						"scope": schema.StringAttribute{
							MarkdownDescription: "Scope path that sets it.",
							Computed:            true,
						},
					},
				},
			},
			"scoped_configs": schema.ListNestedAttribute{
				MarkdownDescription: "Every setting that can be set at a scope, sorted by key.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"key": schema.StringAttribute{
							MarkdownDescription: "Key to give `sonrai_cpf_config`, with `root_scope` " +
								"and `resource_id`.",
							Computed: true,
						},
						"label":       schema.StringAttribute{Computed: true},
						"description": schema.StringAttribute{Computed: true},
						"type": schema.StringAttribute{
							MarkdownDescription: "`boolean` or `integer`.",
							Computed:            true,
						},
						"unit": schema.StringAttribute{Computed: true},
						"default_value": schema.StringAttribute{
							MarkdownDescription: "What applies when no scope sets the key. Empty when " +
								"`fallback_key` applies instead.",
							Computed: true,
						},
						"fallback_key": schema.StringAttribute{
							MarkdownDescription: "Organization-wide setting whose value applies when " +
								"no scope sets the key. Empty when `default_value` applies instead.",
							Computed: true,
						},
						"value": schema.StringAttribute{
							MarkdownDescription: "Value in effect at the scope. Empty when no scope " +
								"was given.",
							Computed: true,
						},
						"source_scope": schema.StringAttribute{
							MarkdownDescription: "Scope path that sets the value. Empty when no scope " +
								"sets it, or none was given.",
							Computed: true,
						},
						"inherited": schema.BoolAttribute{
							MarkdownDescription: "True when the value is set by a scope above the " +
								"one asked about.",
							Computed: true,
						},
					},
				},
			},
		},
	}
}

// scopeRoot returns the root scope a scope path sits under: its first two
// segments.
func scopeRoot(scope string) string {
	parts := strings.SplitN(scope, "/", 3)
	if len(parts) < 2 {
		return scope
	}
	return parts[0] + "/" + parts[1]
}

func (d *cpfConfigsDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{
		datasourcevalidator.RequiredTogether(path.MatchRoot("root_scope"), path.MatchRoot("resource_id")),
	}
}

func (d *cpfConfigsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if api := configureClient(req.ProviderData, &resp.Diagnostics); api != nil {
		d.api = api
	}
}

func (d *cpfConfigsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config cpfConfigsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	settings, err := d.api.CPFSettings(ctx)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to list settings", err)...)
		return
	}

	scope := ""
	effective := map[string]client.EffectiveScopedCPFSetting{}
	if !config.ResourceID.IsNull() {
		scope, err = scopeByID(ctx, d.api, config.RootScope, config.ResourceID)
		if err != nil {
			resp.Diagnostics.Append(diagnoseScopeByID(config.RootScope, config.ResourceID, err)...)
			return
		}
		items, err := d.api.EffectiveScopedCPFSettings(ctx, scope)
		if err != nil {
			resp.Diagnostics.Append(diagnoseAPIError("Unable to read the settings in effect at the scope", err)...)
			return
		}
		for _, item := range items {
			effective[item.Key] = item
		}
	}

	keys := make([]string, 0, len(settings))
	values := make([]attr.Value, 0, len(settings))
	for _, setting := range settings {
		obj, diags := types.ObjectValue(cpfConfigAttrTypes, map[string]attr.Value{
			"key":           types.StringValue(setting.Key),
			"value":         types.StringValue(setting.Value),
			"default_value": types.StringValue(setting.DefaultValue),
			"label":         types.StringValue(setting.Label),
			"description":   types.StringValue(setting.Description),
			"location":      types.StringValue(setting.Location),
			"type":          types.StringValue(setting.Type),
			"unit":          types.StringValue(setting.Unit),
			"display_unit":  types.StringValue(setting.UIUnit),
			"overridden":    types.BoolValue(setting.Value != setting.DefaultValue),
		})
		resp.Diagnostics.Append(diags...)
		values = append(values, obj)
		keys = append(keys, setting.Key)
	}

	overrides, err := d.api.ScopedCPFOverrides(ctx)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to list the settings set at a scope", err)...)
		return
	}
	overrideValues := make([]attr.Value, 0, len(overrides))
	for _, override := range overrides {
		obj, diags := types.ObjectValue(scopedCPFOverrideAttrTypes, map[string]attr.Value{
			"key":         types.StringValue(override.Key),
			"value":       types.StringValue(override.Value),
			"root_scope":  types.StringValue(scopeRoot(override.Scope)),
			"resource_id": types.StringValue(scopeResourceID(override.Scope)),
			"scope":       types.StringValue(override.Scope),
		})
		resp.Diagnostics.Append(diags...)
		overrideValues = append(overrideValues, obj)
	}

	definitions := client.ScopedCPFSettingDefinitions()
	scopedValues := make([]attr.Value, 0, len(definitions))
	for _, def := range definitions {
		item := effective[def.Key]
		obj, diags := types.ObjectValue(scopedCPFConfigAttrTypes, map[string]attr.Value{
			"key":           types.StringValue(def.Key),
			"label":         types.StringValue(def.Label),
			"description":   types.StringValue(def.Description),
			"type":          types.StringValue(def.Type),
			"unit":          types.StringValue(def.Unit),
			"default_value": types.StringValue(def.DefaultValue),
			"fallback_key":  types.StringValue(def.FallbackKey),
			"value":         types.StringValue(item.Value),
			"source_scope":  types.StringValue(item.SourceScope),
			"inherited":     types.BoolValue(item.Inherited),
		})
		resp.Diagnostics.Append(diags...)
		scopedValues = append(scopedValues, obj)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	list, diags := types.ListValue(types.ObjectType{AttrTypes: cpfConfigAttrTypes}, values)
	resp.Diagnostics.Append(diags...)
	scopedList, diags := types.ListValue(types.ObjectType{AttrTypes: scopedCPFConfigAttrTypes}, scopedValues)
	resp.Diagnostics.Append(diags...)
	overrideList, diags := types.ListValue(types.ObjectType{AttrTypes: scopedCPFOverrideAttrTypes}, overrideValues)
	resp.Diagnostics.Append(diags...)
	keySet, diags := stringsToSet(ctx, keys)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	config.ID = types.StringValue("organization")
	if scope != "" {
		config.ID = types.StringValue(scope)
	}
	config.Scope = types.StringValue(scope)
	config.Keys = keySet
	config.Configs = list
	config.ScopedConfigs = scopedList
	config.Overrides = overrideList
	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}
