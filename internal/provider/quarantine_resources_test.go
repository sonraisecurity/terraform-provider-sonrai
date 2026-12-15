package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/sonraisecurity/terraform-provider-sonrai/internal/client"
)

func TestQuarantineAndSettingResourceSchemas(t *testing.T) {
	cases := []struct {
		name     string
		resource resource.Resource
		required []string
		optional []string
		computed []string
	}{
		{
			name:     "sonrai_quarantined_identity",
			resource: NewQuarantinedIdentityResource(),
			required: []string{"root_scope", "identity"},
			optional: []string{"resource_id"},
			computed: []string{"id", "scope", "name", "quarantined_on"},
		},
		{
			name:     "sonrai_zombie_quarantine",
			resource: NewZombieQuarantineResource(),
			required: []string{"root_scope", "resource_id"},
			optional: []string{"days_since_last_used", "triggers", "release_on_destroy"},
			computed: []string{"id", "scope", "quarantined_count"},
		},
		{
			name:     "sonrai_cpf_config",
			resource: NewCPFConfigResource(),
			required: []string{"key", "value"},
			optional: []string{"root_scope", "resource_id"},
			computed: []string{"id", "scope", "label", "type", "unit", "default_value"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meta := &resource.MetadataResponse{}
			tc.resource.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "sonrai"}, meta)
			if meta.TypeName != tc.name {
				t.Errorf("TypeName = %q, want %q", meta.TypeName, tc.name)
			}
			attrs := thirdPartySchema(t, tc.resource).Attributes
			for _, name := range tc.required {
				if a, ok := attrs[name]; !ok || !a.IsRequired() {
					t.Errorf("%s must be required", name)
				}
			}
			for _, name := range tc.optional {
				if a, ok := attrs[name]; !ok || !a.IsOptional() {
					t.Errorf("%s must be optional", name)
				}
			}
			for _, name := range tc.computed {
				a, ok := attrs[name]
				if !ok {
					t.Fatalf("missing %s", name)
				}
				if !a.IsComputed() || a.IsOptional() {
					t.Errorf("%s should be computed-only", name)
				}
			}
			// Quarantine and settings take effect as applied, so nothing here
			// may ask to be wired into a submission.
			for _, staged := range []string{"pending", "revision"} {
				if _, has := attrs[staged]; has {
					t.Errorf("%s implies a staged change, and nothing here is staged", staged)
				}
			}
			if _, has := attrs["scope"]; has && attrs["scope"].IsOptional() {
				t.Error("scope must never be an input: resources are addressed by root_scope and resource_id")
			}
		})
	}
}

func TestQuarantineAndSettingDataSourceSchemas(t *testing.T) {
	cases := map[string]datasource.DataSource{
		"sonrai_quarantined_identities": NewQuarantinedIdentitiesDataSource(),
		"sonrai_cpf_configs":            NewCPFConfigsDataSource(),
	}
	for name, ds := range cases {
		t.Run(name, func(t *testing.T) {
			meta := &datasource.MetadataResponse{}
			ds.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "sonrai"}, meta)
			if meta.TypeName != name {
				t.Errorf("TypeName = %q, want %q", meta.TypeName, name)
			}
			resp := &datasource.SchemaResponse{}
			ds.Schema(context.Background(), datasource.SchemaRequest{}, resp)
			if diags := resp.Schema.ValidateImplementation(context.Background()); diags.HasError() {
				t.Fatalf("invalid schema: %s", diags)
			}
			if scope := resp.Schema.Attributes["scope"]; scope == nil || !scope.IsComputed() || scope.IsOptional() {
				t.Error("scope must be computed-only")
			}
		})
	}
}

func staged(action string, deploying bool) client.StagedQuarantine {
	return client.StagedQuarantine{Action: action, InTransaction: deploying}
}

func TestQuarantineCreateAction(t *testing.T) {
	quarantined := &client.QuarantinedIdentity{}
	cases := []struct {
		name  string
		state client.QuarantineState
		want  string
	}{
		{"nothing held", client.QuarantineState{}, quarantineCreateApply},
		{"already quarantined", client.QuarantineState{Quarantined: quarantined}, quarantineCreateAdopt},
		{"staged in the console, not applied", client.QuarantineState{
			Staged: []client.StagedQuarantine{staged("ADD", false)},
		}, quarantineCreateApply},
		{"release staged in the console", client.QuarantineState{
			Quarantined: quarantined, Staged: []client.StagedQuarantine{staged("REMOVE", false)},
		}, quarantineCreateAdopt},
		{"quarantine being applied", client.QuarantineState{Staged: []client.StagedQuarantine{staged("ADD", true)}}, quarantineCreateBusy},
		{"release being applied", client.QuarantineState{
			Quarantined: quarantined, Staged: []client.StagedQuarantine{staged("REMOVE", true)},
		}, quarantineCreateBusy},
	}
	for _, tc := range cases {
		if got := quarantineCreateAction(&tc.state); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestQuarantineDeleteAction(t *testing.T) {
	quarantined := &client.QuarantinedIdentity{}
	cases := []struct {
		name  string
		state client.QuarantineState
		want  string
	}{
		{"nothing held", client.QuarantineState{}, quarantineDeleteNothing},
		{"only staged in the console", client.QuarantineState{
			Staged: []client.StagedQuarantine{staged("ADD", false)},
		}, quarantineDeleteNothing},
		{"quarantined", client.QuarantineState{Quarantined: quarantined}, quarantineDeleteRelease},
		{"release staged in the console", client.QuarantineState{
			Quarantined: quarantined, Staged: []client.StagedQuarantine{staged("REMOVE", false)},
		}, quarantineDeleteRelease},
		{"quarantine being applied", client.QuarantineState{Staged: []client.StagedQuarantine{staged("ADD", true)}}, quarantineDeleteBusy},
		{"release being applied", client.QuarantineState{
			Quarantined: quarantined, Staged: []client.StagedQuarantine{staged("REMOVE", true)},
		}, quarantineDeleteBusy},
	}
	for _, tc := range cases {
		if got := quarantineDeleteAction(&tc.state); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestParseQuarantinedIdentityImportID(t *testing.T) {
	valid := []struct {
		id, identity, rootScope, resourceID string
	}{
		{"arn:aws:iam::123456789012:role/Example@aws/r-abcd",
			"arn:aws:iam::123456789012:role/Example", "aws/r-abcd", "123456789012"},
		{"arn:aws:iam::123456789012:role/Example@aws/r-abcd@123456789012",
			"arn:aws:iam::123456789012:role/Example", "aws/r-abcd", "123456789012"},
		{"arn:aws:iam::123456789012:user/someone@example.com@aws/r-abcd",
			"arn:aws:iam::123456789012:user/someone@example.com", "aws/r-abcd", "123456789012"},
	}
	for _, tc := range valid {
		identity, rootScope, resourceID, err := parseQuarantinedIdentityImportID(tc.id)
		if err != nil {
			t.Errorf("%q: %v", tc.id, err)
			continue
		}
		if identity != tc.identity || rootScope != tc.rootScope || resourceID != tc.resourceID {
			t.Errorf("%q parsed as %q, %q, %q", tc.id, identity, rootScope, resourceID)
		}
	}

	invalid := []string{
		"",
		"arn:aws:iam::123456789012:role/Example",
		"arn:aws:iam::123456789012:role/Example@",
		"arn:aws:iam::123456789012:role/Example@gcp/123",
		"arn:aws:iam::123456789012:role/Example@aws/r-abcd/ou-1/123456789012",
		"arn:aws:iam::123456789012:role/Example@aws/r-abcd@999999999999",
		"arn:aws:iam::123456789012:role/*@aws/r-abcd",
		"*e/BreakGlass@aws/r-abcd",
		"@aws/r-abcd",
	}
	for _, id := range invalid {
		if _, _, _, err := parseQuarantinedIdentityImportID(id); err == nil {
			t.Errorf("%q should be rejected", id)
		}
	}
}

func TestFormatQuarantinedOn(t *testing.T) {
	if got := formatQuarantinedOn(1796945948788); got != "2026-12-10T23:39:08Z" {
		t.Errorf("got %q", got)
	}
	if got := formatQuarantinedOn(0); got != "" {
		t.Errorf("zero should be empty, got %q", got)
	}
}

func TestApplyQuarantineState(t *testing.T) {
	var m quarantinedIdentityModel
	applyQuarantineState(&m, &client.QuarantineState{
		Quarantined: &client.QuarantinedIdentity{Name: "Example", QuarantinedOn: 1796945948788},
	})
	if m.Name.ValueString() != "Example" || m.QuarantinedOn.ValueString() != "2026-12-10T23:39:08Z" {
		t.Errorf("quarantined: %+v", m)
	}
}

func triggers(t *testing.T, values map[string]string) types.Map {
	t.Helper()
	elements := make(map[string]attr.Value, len(values))
	for k, v := range values {
		elements[k] = types.StringValue(v)
	}
	return types.MapValueMust(types.StringType, elements)
}

func TestZombieRunNeeded(t *testing.T) {
	state := zombieQuarantineModel{
		DaysSinceLastUsed: types.Int64Value(90),
		Triggers:          triggers(t, map[string]string{"run": "1"}),
	}
	same := state
	retriggered := state
	retriggered.Triggers = triggers(t, map[string]string{"run": "2"})

	cases := []struct {
		name       string
		plan       zombieQuarantineModel
		configured types.Int64
		want       bool
	}{
		{"nothing changed, days left to the platform", same, types.Int64Null(), false},
		{"nothing changed, days written out", same, types.Int64Value(90), false},
		{"days changed", same, types.Int64Value(30), true},
		{"trigger changed", retriggered, types.Int64Null(), true},
	}
	for _, tc := range cases {
		if got := zombieRunNeeded(state, tc.plan, tc.configured); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestScopeRoot(t *testing.T) {
	cases := map[string]string{
		"aws/r-abcd":                   "aws/r-abcd",
		"aws/r-abcd/ou-1/123456789012": "aws/r-abcd",
		"gcp/123/folders|9":            "gcp/123",
		"odd":                          "odd",
	}
	for scope, want := range cases {
		if got := scopeRoot(scope); got != want {
			t.Errorf("scopeRoot(%q) = %q, want %q", scope, got, want)
		}
	}
}

func TestParseQuarantinedIdentityImportIDForGCP(t *testing.T) {
	const sa = "principal://iam.googleapis.com/projects/-/serviceAccounts/svc@my-project.iam.gserviceaccount.com"
	identity, rootScope, resourceID, err := parseQuarantinedIdentityImportID(sa + "@gcp/organizations|123@my-project")
	if err != nil || identity != sa || rootScope != "gcp/organizations|123" || resourceID != "my-project" {
		t.Errorf("parsed as %q, %q, %q, %v", identity, rootScope, resourceID, err)
	}
	identity, _, resourceID, err = parseQuarantinedIdentityImportID(sa + "@gcp/organizations|123@projects|my-project")
	if err != nil || identity != sa || resourceID != "projects|my-project" {
		t.Errorf("parsed as %q, %q, %v", identity, resourceID, err)
	}

	invalid := []string{
		sa + "@gcp/organizations|123",
		sa + "@aws/r-abcd@my-project",
		sa + "@gcp/organizations|123/folders|9@my-project",
		"principalSet://goog/group/team@example.com@gcp/organizations|123@my-project",
		"arn:aws:iam::123456789012:role/Example@gcp/organizations|123@123456789012",
	}
	for _, id := range invalid {
		if _, _, _, err := parseQuarantinedIdentityImportID(id); err == nil {
			t.Errorf("%q should be rejected", id)
		}
	}
}

func TestCheckQuarantineAddress(t *testing.T) {
	const arn = "arn:aws:iam::123456789012:role/Example"
	const sa = "principal://iam.googleapis.com/projects/-/serviceAccounts/svc@my-project.iam.gserviceaccount.com"
	cases := []struct {
		identity, rootScope, resourceID, attribute string
	}{
		{arn, "aws/r-abcd", "", ""},
		{arn, "aws/r-abcd", "123456789012", ""},
		{arn, "aws/r-abcd", "999999999999", "resource_id"},
		{arn, "gcp/organizations|123", "", "root_scope"},
		{sa, "gcp/organizations|123", "my-project", ""},
		{sa, "gcp/organizations|123", "", "resource_id"},
		{sa, "aws/r-abcd", "my-project", "root_scope"},
		{sa, "", "my-project", ""},
		{"not an identity", "aws/r-abcd", "", ""},
	}
	for _, tc := range cases {
		got := ""
		if bad := checkQuarantineAddress(tc.identity, tc.rootScope, tc.resourceID); bad != nil {
			got = bad.attribute
		}
		if got != tc.attribute {
			t.Errorf("%s in %s at %q: blamed %q, want %q", tc.identity, tc.rootScope, tc.resourceID, got, tc.attribute)
		}
	}
}

func TestZombieReleaseDiagnostics(t *testing.T) {
	const scope = "aws/r-abcd/111111111111"

	if diags := zombieReleaseDiagnostics(scope, &client.QuarantineRelease{Found: 3}, nil); diags.HasError() {
		t.Errorf("a release that left nothing behind should not fail: %v", diags)
	}
	if diags := zombieReleaseDiagnostics(scope, &client.QuarantineRelease{}, nil); diags.HasError() {
		t.Errorf("a scope with nothing quarantined should not fail: %v", diags)
	}

	left := &client.QuarantineRelease{Found: 3, Remaining: []client.QuarantinedIdentity{
		{ResourceID: "arn:aws:iam::111111111111:role/Stuck"}}}
	diags := zombieReleaseDiagnostics(scope, left, nil)
	if !diags.HasError() || !strings.Contains(diags[0].Detail(), "role/Stuck") {
		t.Errorf("an identity still quarantined must fail the destroy and be named: %v", diags)
	}

	partial := &client.QuarantineRelease{Found: 600, TransactionIDs: []string{"tx-1"}}
	diags = zombieReleaseDiagnostics(scope, partial, errors.New("timed out"))
	if !diags.HasError() || !strings.Contains(diags[0].Detail(), "tx-1") || !strings.Contains(diags[0].Detail(), "timed out") {
		t.Errorf("a release that failed part of the way must say what was accepted: %v", diags)
	}

	if diags := zombieReleaseDiagnostics(scope, nil, errors.New("refused")); !diags.HasError() {
		t.Error("a release that never started must fail the destroy")
	}
}

func TestQuarantineAllRecordsWhatWasAppliedNotWhatWasSubmitted(t *testing.T) {
	if got := zombiesAdded(10, 17); got != 7 {
		t.Errorf("zombiesAdded(10, 17) = %d", got)
	}
	if got := zombiesAdded(10, 8); got != 0 {
		t.Errorf("a count that fell during the run should record 0, got %d", got)
	}

	if warning := quarantineAllShortfall("aws/r-abcd", 7, 7, ""); warning != nil {
		t.Errorf("a run that applied all it took on should not warn: %v", warning)
	}
	if warning := quarantineAllShortfall("aws/r-abcd", 0, 0, ""); warning != nil {
		t.Errorf("a run with nothing to do should not warn: %v", warning)
	}
	warning := quarantineAllShortfall("aws/r-abcd", 7, 5, "invalid principal: x")
	if warning == nil || warning.Severity() != diag.SeverityWarning ||
		!strings.Contains(warning.Detail(), "invalid principal: x") {
		t.Errorf("a shortfall should warn and quote the transaction, got %v", warning)
	}
}

func TestQuarantinedElsewhere(t *testing.T) {
	target := client.QuarantineTarget{Account: "projects|my-project"}
	at := func(scope string) *client.QuarantineState {
		return &client.QuarantineState{Quarantined: &client.QuarantinedIdentity{Scope: scope}}
	}
	if got := quarantinedElsewhere(&client.QuarantineState{}, target); got != "" {
		t.Errorf("an identity that is not quarantined is nowhere else, got %q", got)
	}
	if got := quarantinedElsewhere(at("gcp/organizations|1/folders|2/projects|my-project"), target); got != "" {
		t.Errorf("the same project under any folder is here, got %q", got)
	}
	other := "gcp/organizations|1/projects|other-project"
	if got := quarantinedElsewhere(at(other), target); got != other {
		t.Errorf("another project should be reported, got %q", got)
	}
}

func TestQuarantinedIdentityIDIsTheImportID(t *testing.T) {
	aws := quarantinedIdentityModel{
		Identity:   types.StringValue("arn:aws:iam::123456789012:role/Example"),
		RootScope:  types.StringValue("aws/r-abcd"),
		ResourceID: types.StringValue("123456789012"),
	}
	gcp := quarantinedIdentityModel{
		Identity:   types.StringValue("principal://iam.googleapis.com/projects/-/serviceAccounts/svc@my-project.iam.gserviceaccount.com"),
		RootScope:  types.StringValue("gcp/organizations|123"),
		ResourceID: types.StringValue("my-project"),
	}
	for _, m := range []quarantinedIdentityModel{aws, gcp} {
		identity, rootScope, resourceID, err := parseQuarantinedIdentityImportID(quarantinedIdentityID(m))
		if err != nil || identity != m.Identity.ValueString() || rootScope != m.RootScope.ValueString() ||
			resourceID != m.ResourceID.ValueString() {
			t.Errorf("id %q does not import back to the resource: %q, %q, %q, %v",
				quarantinedIdentityID(m), identity, rootScope, resourceID, err)
		}
	}
}

func TestQuarantineAllTimeoutAllowsForLargeOrganizations(t *testing.T) {
	if got := quarantineAllTimeout(0); got != quarantineChangeTimeout {
		t.Errorf("nothing to apply should wait only for a turn, got %s", got)
	}
	// Fourteen a second was measured; anything near it must not time out.
	if got := quarantineAllTimeout(250_000); got < 10*time.Hour {
		t.Errorf("250,000 identities take about five hours, and the wait is only %s", got)
	}
}
