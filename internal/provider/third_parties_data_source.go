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
	_ datasource.DataSource              = (*thirdPartiesDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*thirdPartiesDataSource)(nil)
)

type thirdPartiesDataSource struct {
	api *client.Client
}

// NewThirdPartiesDataSource returns the sonrai_third_parties data source.
func NewThirdPartiesDataSource() datasource.DataSource { return &thirdPartiesDataSource{} }

type thirdPartiesModel struct {
	ID            types.String `tfsdk:"id"`
	RootScope     types.String `tfsdk:"root_scope"`
	ResourceID    types.String `tfsdk:"resource_id"`
	Scope         types.String `tfsdk:"scope"`
	Mode          types.String `tfsdk:"mode"`
	ModePending   types.Bool   `tfsdk:"mode_pending"`
	ThirdPartyIDs types.Set    `tfsdk:"third_party_ids"`
	ThirdParties  types.List   `tfsdk:"third_parties"`
}

var thirdPartyAttrTypes = map[string]attr.Type{
	"third_party_id": types.StringType,
	"name":           types.StringType,
	"status":         types.StringType,
	"pending":        types.BoolType,
	"source":         types.StringType,
	"display_only":   types.BoolType,
	"account_ids":    types.SetType{ElemType: types.StringType},
}

func (d *thirdPartiesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_third_parties"
}

func (d *thirdPartiesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists the third parties under a root scope, with whether each is " +
			"granted or blocked, and the scope's third-party mode.\n\n" +
			"Use it to find the `third_party_id` that `sonrai_third_party_access` takes, and to see " +
			"what a `sonrai_third_party_mode` would leave granted before switching it.\n\n" +
			"The list covers the whole root scope unless `resource_id` narrows it to one account or " +
			"organizational unit. A third party appears where it has been seen reaching an account, " +
			"or where someone has granted or blocked it.\n\n" +
			"AWS only for now.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Same as `scope`.",
				Computed:            true,
			},
			"root_scope": schema.StringAttribute{
				MarkdownDescription: "Cloud organization root scope, for example `aws/r-abcd`. " +
					"AWS only for now.",
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthAtMost(1024),
					stringvalidator.RegexMatches(awsScopePattern, "must be an aws/ scope; third-party controls are AWS only for now"),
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
			"mode": schema.StringAttribute{
				MarkdownDescription: "Third-party mode at the scope: `DEFAULT_GRANTED`, " +
					"`DEFAULT_BLOCKED`, or `MIXED` when the accounts under it disagree.",
				Computed: true,
			},
			"mode_pending": schema.BoolAttribute{
				MarkdownDescription: "True while a mode change under the scope is staged and not yet deployed.",
				Computed:            true,
			},
			"third_party_ids": schema.SetAttribute{
				MarkdownDescription: "Just the ids.",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"third_parties": schema.ListNestedAttribute{
				MarkdownDescription: "Every third party at the scope, sorted by id.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"third_party_id": schema.StringAttribute{
							MarkdownDescription: "Id to give `sonrai_third_party_access`.",
							Computed:            true,
						},
						"name": schema.StringAttribute{Computed: true},
						"status": schema.StringAttribute{
							MarkdownDescription: "`GRANTED`, `BLOCKED`, or `MIXED` when the accounts " +
								"under the scope disagree. A staged change is already counted.",
							Computed: true,
						},
						"pending": schema.BoolAttribute{
							MarkdownDescription: "True while a change to this third party is staged and not yet deployed.",
							Computed:            true,
						},
						"source": schema.StringAttribute{
							MarkdownDescription: "Where the platform's record of the third party came from.",
							Computed:            true,
						},
						"display_only": schema.BoolAttribute{
							MarkdownDescription: "True for a third party the platform lists and does not " +
								"control. `sonrai_third_party_access` rejects it.",
							Computed: true,
						},
						"account_ids": schema.SetAttribute{
							MarkdownDescription: "The third party's own cloud account ids.",
							ElementType:         types.StringType,
							Computed:            true,
						},
					},
				},
			},
		},
	}
}

func (d *thirdPartiesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if api := configureClient(req.ProviderData, &resp.Diagnostics); api != nil {
		d.api = api
	}
}

func (d *thirdPartiesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config thirdPartiesModel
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

	mode, err := d.api.ThirdPartyMode(ctx, scope)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to read third-party mode", err)...)
		return
	}
	parties, err := d.api.ThirdParties(ctx, scope)
	if err != nil {
		resp.Diagnostics.Append(diagnoseAPIError("Unable to list third parties", err)...)
		return
	}

	values := make([]attr.Value, 0, len(parties))
	ids := make([]string, 0, len(parties))
	for _, party := range parties {
		accountIDs, diags := stringsToSet(ctx, party.AccountIDs)
		resp.Diagnostics.Append(diags...)
		obj, diags := types.ObjectValue(thirdPartyAttrTypes, map[string]attr.Value{
			"third_party_id": types.StringValue(party.ID),
			"name":           types.StringValue(party.Name),
			"status":         types.StringValue(party.Status),
			"pending":        types.BoolValue(party.Pending),
			"source":         types.StringValue(party.Source),
			"display_only":   types.BoolValue(party.DisplayOnly),
			"account_ids":    accountIDs,
		})
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		values = append(values, obj)
		ids = append(ids, party.ID)
	}

	list, diags := types.ListValue(types.ObjectType{AttrTypes: thirdPartyAttrTypes}, values)
	resp.Diagnostics.Append(diags...)
	idSet, diags := stringsToSet(ctx, ids)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	config.ID = types.StringValue(scope)
	config.Scope = types.StringValue(scope)
	config.Mode = types.StringValue(mode.State)
	config.ModePending = types.BoolValue(mode.Pending)
	config.ThirdPartyIDs = idSet
	config.ThirdParties = list
	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}
