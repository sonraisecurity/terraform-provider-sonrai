package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/sonraisecurity/terraform-provider-sonrai/internal/client"
)

var (
	_ datasource.DataSource              = (*quarantinedIdentitiesDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*quarantinedIdentitiesDataSource)(nil)
)

type quarantinedIdentitiesDataSource struct {
	api *client.Client
}

// NewQuarantinedIdentitiesDataSource returns the sonrai_quarantined_identities
// data source.
func NewQuarantinedIdentitiesDataSource() datasource.DataSource {
	return &quarantinedIdentitiesDataSource{}
}

type quarantinedIdentitiesModel struct {
	ID         types.String `tfsdk:"id"`
	RootScope  types.String `tfsdk:"root_scope"`
	ResourceID types.String `tfsdk:"resource_id"`
	Scope      types.String `tfsdk:"scope"`
	// A list, though the ids are unique: the framework checks a set for
	// duplicates pair by pair, which never finishes for the hundreds of
	// thousands an organization can hold.
	Identities  types.List `tfsdk:"identities"`
	Quarantined types.List `tfsdk:"quarantined"`
	Staged      types.List `tfsdk:"staged"`
}

var quarantinedIdentityAttrTypes = map[string]attr.Type{
	"identity":            types.StringType,
	"name":                types.StringType,
	"resource_id":         types.StringType,
	"scope":               types.StringType,
	"quarantined_on":      types.StringType,
	"quarantined_by":      types.StringType,
	"quarantined_by_name": types.StringType,
	"release_pending":     types.BoolType,
}

var stagedQuarantineAttrTypes = map[string]attr.Type{
	"identity":    types.StringType,
	"name":        types.StringType,
	"resource_id": types.StringType,
	"scope":       types.StringType,
	"action":      types.StringType,
	"staged_by":   types.StringType,
	"deploying":   types.BoolType,
}

func (d *quarantinedIdentitiesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_quarantined_identities"
}

func (d *quarantinedIdentitiesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists the identities in quarantine under a root scope, and the " +
			"quarantines and releases that are staged and not yet deployed.\n\n" +
			"The list covers the whole root scope unless `resource_id` narrows it to one account " +
			"or organizational unit. It includes every quarantined identity, however it got there: " +
			"from the console, by auto-quarantine, by a `sonrai_zombie_quarantine` or by a " +
			"`sonrai_quarantined_identity`.\n\n" +
			"AWS and GCP only.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Same as `scope`.",
				Computed:            true,
			},
			"root_scope": schema.StringAttribute{
				MarkdownDescription: "Cloud organization root scope, for example `aws/r-abcd`.",
				Required:            true,
				Validators: []validator.String{
					stringvalidator.LengthAtMost(1024),
					stringvalidator.RegexMatches(quarantineScopePattern, "must be an aws/ or gcp/ scope; quarantine is not available in other clouds"),
				},
			},
			"resource_id": schema.StringAttribute{
				MarkdownDescription: "Cloud-native id of an account or organizational unit to narrow " +
					"the list to, such as `123456789012`. Leave it out to list the whole root scope.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 256),
					stringvalidator.RegexMatches(hierarchyResourceIDPattern,
						"must be a cloud resource id, not a scope path"),
				},
			},
			"scope": schema.StringAttribute{
				MarkdownDescription: "Scope path the list was read at.",
				Computed:            true,
			},
			"identities": schema.ListAttribute{
				MarkdownDescription: "Just the ids of the identities in quarantine, sorted: ARNs in AWS.",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"quarantined": schema.ListNestedAttribute{
				MarkdownDescription: "Every identity in quarantine at the scope, sorted by id.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"identity": schema.StringAttribute{
							MarkdownDescription: "The identity's id: its ARN in AWS, which is what " +
								"`sonrai_quarantined_identity` takes.",
							Computed: true,
						},
						"name": schema.StringAttribute{Computed: true},
						"resource_id": schema.StringAttribute{
							MarkdownDescription: "Id of the account or project the identity lives in.",
							Computed:            true,
						},
						"scope": schema.StringAttribute{
							MarkdownDescription: "Scope path of that account or project.",
							Computed:            true,
						},
						"quarantined_on": schema.StringAttribute{
							MarkdownDescription: "When the identity went into quarantine, in RFC 3339.",
							Computed:            true,
						},
						"quarantined_by": schema.StringAttribute{
							MarkdownDescription: "Platform id of whoever quarantined it.",
							Computed:            true,
						},
						"quarantined_by_name": schema.StringAttribute{
							MarkdownDescription: "Display name of whoever quarantined it.",
							Computed:            true,
						},
						"release_pending": schema.BoolAttribute{
							MarkdownDescription: "True while a release of this identity is staged and " +
								"not yet deployed.",
							Computed: true,
						},
					},
				},
			},
			"staged": schema.ListNestedAttribute{
				MarkdownDescription: "Every quarantine or release someone staged at the scope in the " +
					"console and has not applied, or that a transaction is applying now. The " +
					"provider's own quarantine resources stage nothing.",
				Computed: true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"identity": schema.StringAttribute{Computed: true},
						"name":     schema.StringAttribute{Computed: true},
						"resource_id": schema.StringAttribute{
							MarkdownDescription: "Id of the account or project the identity lives in.",
							Computed:            true,
						},
						"scope": schema.StringAttribute{Computed: true},
						"action": schema.StringAttribute{
							MarkdownDescription: "`ADD` for a quarantine, `REMOVE` for a release.",
							Computed:            true,
						},
						"staged_by": schema.StringAttribute{
							MarkdownDescription: "Platform id of whoever staged it.",
							Computed:            true,
						},
						"deploying": schema.BoolAttribute{
							MarkdownDescription: "True once a transaction has picked the change up.",
							Computed:            true,
						},
					},
				},
			},
		},
	}
}

func (d *quarantinedIdentitiesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if api := configureClient(req.ProviderData, &resp.Diagnostics); api != nil {
		d.api = api
	}
}

func (d *quarantinedIdentitiesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config quarantinedIdentitiesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scope := config.RootScope.ValueString()
	if !config.ResourceID.IsNull() {
		resolved, err := scopeByID(ctx, d.api, config.RootScope, config.ResourceID)
		if err != nil {
			resp.Diagnostics.Append(diagnoseScopeByID(config.RootScope, config.ResourceID, err)...)
			return
		}
		scope = resolved
	}

	quarantined, err := d.api.QuarantinedIdentities(ctx, scope)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to list quarantined identities", err)...)
		return
	}
	staged, err := d.api.StagedQuarantines(ctx, scope)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to list staged quarantine changes", err)...)
		return
	}

	releasing := make(map[string]struct{}, len(staged))
	stagedValues := make([]attr.Value, 0, len(staged))
	for _, entry := range staged {
		if entry.Action == client.QuarantineActionRemove {
			releasing[entry.ResourceID] = struct{}{}
		}
		obj, diags := types.ObjectValue(stagedQuarantineAttrTypes, map[string]attr.Value{
			"identity":    types.StringValue(entry.ResourceID),
			"name":        types.StringValue(entry.Name),
			"resource_id": types.StringValue(scopeResourceID(entry.Scope)),
			"scope":       types.StringValue(entry.Scope),
			"action":      types.StringValue(entry.Action),
			"staged_by":   types.StringValue(entry.StagedBy),
			"deploying":   types.BoolValue(entry.InTransaction),
		})
		resp.Diagnostics.Append(diags...)
		stagedValues = append(stagedValues, obj)
	}

	ids := make([]string, 0, len(quarantined))
	quarantinedValues := make([]attr.Value, 0, len(quarantined))
	for _, identity := range quarantined {
		_, release := releasing[identity.ResourceID]
		obj, diags := types.ObjectValue(quarantinedIdentityAttrTypes, map[string]attr.Value{
			"identity":            types.StringValue(identity.ResourceID),
			"name":                types.StringValue(identity.Name),
			"resource_id":         types.StringValue(scopeResourceID(identity.Scope)),
			"scope":               types.StringValue(identity.Scope),
			"quarantined_on":      types.StringValue(formatQuarantinedOn(identity.QuarantinedOn)),
			"quarantined_by":      types.StringValue(identity.QuarantinedBy),
			"quarantined_by_name": types.StringValue(identity.QuarantinedByName),
			"release_pending":     types.BoolValue(release),
		})
		resp.Diagnostics.Append(diags...)
		quarantinedValues = append(quarantinedValues, obj)
		ids = append(ids, identity.ResourceID)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	quarantinedList, diags := types.ListValue(types.ObjectType{AttrTypes: quarantinedIdentityAttrTypes}, quarantinedValues)
	resp.Diagnostics.Append(diags...)
	stagedList, diags := types.ListValue(types.ObjectType{AttrTypes: stagedQuarantineAttrTypes}, stagedValues)
	resp.Diagnostics.Append(diags...)
	idList, diags := types.ListValueFrom(ctx, types.StringType, ids)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	config.ID = types.StringValue(scope)
	config.Scope = types.StringValue(scope)
	config.Identities = idList
	config.Quarantined = quarantinedList
	config.Staged = stagedList
	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}
