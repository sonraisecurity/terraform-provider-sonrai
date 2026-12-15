package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/sonraisecurity/terraform-provider-sonrai/internal/client"
)

func thirdPartySchema(t *testing.T, r resource.Resource) schema.Schema {
	t.Helper()
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("schema diagnostics: %s", resp.Diagnostics)
	}
	if diags := resp.Schema.ValidateImplementation(context.Background()); diags.HasError() {
		t.Fatalf("invalid schema: %s", diags)
	}
	return resp.Schema
}

func TestThirdPartyResourceSchemas(t *testing.T) {
	cases := []struct {
		name     string
		resource resource.Resource
		required []string
		computed []string
	}{
		{
			name:     "sonrai_third_party_mode",
			resource: NewThirdPartyModeResource(),
			required: []string{"root_scope", "resource_id", "mode"},
			computed: []string{"id", "previous_mode", "scope", "pending", "revision"},
		},
		{
			name:     "sonrai_third_party_access",
			resource: NewThirdPartyAccessResource(),
			required: []string{"root_scope", "resource_id", "third_party_id", "access"},
			computed: []string{"id", "previous_access", "scope", "third_party_name", "pending", "revision"},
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
				if attr, ok := attrs[name]; !ok || !attr.IsRequired() {
					t.Errorf("%s must be required", name)
				}
			}
			for _, name := range tc.computed {
				attr, ok := attrs[name]
				if !ok {
					t.Fatalf("missing %s", name)
				}
				if !attr.IsComputed() || attr.IsOptional() {
					t.Errorf("%s should be computed-only", name)
				}
			}
		})
	}
}

func TestThirdPartiesDataSourceSchema(t *testing.T) {
	ctx := context.Background()
	d := NewThirdPartiesDataSource()

	meta := &datasource.MetadataResponse{}
	d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "sonrai"}, meta)
	if want := "sonrai_third_parties"; meta.TypeName != want {
		t.Errorf("TypeName = %q, want %q", meta.TypeName, want)
	}

	resp := &datasource.SchemaResponse{}
	d.Schema(ctx, datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("schema diagnostics: %s", resp.Diagnostics)
	}
	if diags := resp.Schema.ValidateImplementation(ctx); diags.HasError() {
		t.Fatalf("invalid schema: %s", diags)
	}
	attrs := resp.Schema.Attributes
	if !attrs["root_scope"].IsRequired() {
		t.Error("root_scope must be required")
	}
	// The whole root scope is the default; narrowing is opt-in.
	if !attrs["resource_id"].IsOptional() {
		t.Error("resource_id must be optional")
	}
}

func TestProviderServesThirdParties(t *testing.T) {
	ctx := context.Background()
	p := New("test")().(*sonraiProvider)

	served := map[string]bool{}
	for _, factory := range p.Resources(ctx) {
		resp := &resource.MetadataResponse{}
		factory().Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "sonrai"}, resp)
		served[resp.TypeName] = true
	}
	for _, factory := range p.DataSources(ctx) {
		resp := &datasource.MetadataResponse{}
		factory().Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "sonrai"}, resp)
		served["data."+resp.TypeName] = true
	}
	for _, name := range []string{"sonrai_third_party_mode", "sonrai_third_party_access", "data.sonrai_third_parties"} {
		if !served[name] {
			t.Errorf("provider does not serve %s", name)
		}
	}
}

// TestThirdPartyRestoreAction pins what destroy does: put back what was
// recorded, and stage nothing when there is no record or the platform has
// already moved on.
func TestThirdPartyRestoreAction(t *testing.T) {
	cases := []struct {
		name                        string
		declared, previous, current string
		settable                    bool
		want                        string
	}{
		{"block restored to granted", "blocked", "granted", "blocked", true, thirdPartyRestoreStage},
		{"grant restored to blocked", "granted", "blocked", "granted", true, thirdPartyRestoreStage},
		{"adopted, nothing to undo", "blocked", "blocked", "blocked", true, thirdPartyRestoreNothing},
		{"changed outside terraform", "blocked", "granted", "granted", true, thirdPartyRestoreDrift},
		{"imported block is not lifted", "blocked", "", "blocked", false, thirdPartyRestoreUnrecorded},
		{"imported grant is not revoked", "granted", "", "granted", false, thirdPartyRestoreUnrecorded},
		{"mixed cannot be put back", "DEFAULT_BLOCKED", "MIXED", "DEFAULT_BLOCKED", false, thirdPartyRestoreUnsettable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := thirdPartyRestoreAction(tc.declared, tc.previous, tc.current, tc.settable)
			if got != tc.want {
				t.Errorf("thirdPartyRestoreAction(%q, %q, %q, %v) = %q, want %q",
					tc.declared, tc.previous, tc.current, tc.settable, got, tc.want)
			}
		})
	}
}

func TestThirdPartySettableValues(t *testing.T) {
	for _, mode := range []string{client.ThirdPartyModeGranted, client.ThirdPartyModeBlocked} {
		if !isSettableThirdPartyMode(mode) {
			t.Errorf("%s should be settable", mode)
		}
	}
	for _, mode := range []string{client.ThirdPartyModeMixed, "NULL_MODE", ""} {
		if isSettableThirdPartyMode(mode) {
			t.Errorf("%q should not be settable", mode)
		}
	}
	for _, access := range []string{"mixed", ""} {
		if isSettableThirdPartyAccess(access) {
			t.Errorf("%q should not be settable", access)
		}
	}
}

// TestThirdPartyAccessForKeepsUnknownStatusesDistinct: a status this provider
// does not know must match neither declaration, so it plans as a change
// instead of being read as the declared access.
func TestThirdPartyAccessForKeepsUnknownStatusesDistinct(t *testing.T) {
	cases := map[string]string{
		client.ThirdPartyGranted: thirdPartyAccessGranted,
		client.ThirdPartyBlocked: thirdPartyAccessBlocked,
		"MIXED":                  "mixed",
		"":                       "",
	}
	for status, want := range cases {
		if got := thirdPartyAccessFor(status); got != want {
			t.Errorf("thirdPartyAccessFor(%q) = %q, want %q", status, got, want)
		}
	}
}

func TestSplitThirdPartyAccessID(t *testing.T) {
	valid := []struct {
		id                              string
		thirdParty, rootScope, resource string
	}{
		{"tp-zeta@aws/r-abcd@123456789012", "tp-zeta", "aws/r-abcd", "123456789012"},
		// Nothing promises a third-party id is free of the separator.
		{"vendor@example@aws/r-abcd@123456789012", "vendor@example", "aws/r-abcd", "123456789012"},
	}
	for _, tc := range valid {
		thirdParty, rootScope, resourceID, ok := splitThirdPartyAccessID(tc.id)
		if !ok || thirdParty != tc.thirdParty || rootScope != tc.rootScope || resourceID != tc.resource {
			t.Errorf("splitThirdPartyAccessID(%q) = %q, %q, %q, %v", tc.id, thirdParty, rootScope, resourceID, ok)
		}
	}
	for _, id := range []string{"", "tp-zeta", "aws/r-abcd@123456789012", "@aws/r-abcd@123456789012", "tp@gcp/org@proj", "tp@aws/r-abcd@"} {
		if _, _, _, ok := splitThirdPartyAccessID(id); ok {
			t.Errorf("splitThirdPartyAccessID(%q) should be rejected", id)
		}
	}
}

func TestBlockedOnlyByMode(t *testing.T) {
	cases := map[string]struct {
		want   string
		access client.ThirdPartyAccess
		expect bool
	}{
		"unseen in a blocked account":          {"blocked", client.ThirdPartyAccess{Status: client.ThirdPartyBlocked, FromMode: true}, true},
		"listed and blocked":                   {"blocked", client.ThirdPartyAccess{Status: client.ThirdPartyBlocked}, false},
		"unseen in a granted account":          {"blocked", client.ThirdPartyAccess{Status: client.ThirdPartyGranted, FromMode: true}, false},
		"pre-approved in a blocked account":    {"granted", client.ThirdPartyAccess{Status: client.ThirdPartyBlocked, FromMode: true}, false},
		"granted, unseen in a granted account": {"granted", client.ThirdPartyAccess{Status: client.ThirdPartyGranted, FromMode: true}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := blockedOnlyByMode(tc.want, &tc.access); got != tc.expect {
				t.Errorf("got %v, want %v", got, tc.expect)
			}
		})
	}
}

func TestBlockedOnlyByModeWarning(t *testing.T) {
	const scope = "aws/r-abcd/123456789012"
	cases := map[string]struct {
		access   client.ThirdPartyAccess
		contains string
		excludes string
	}{
		"deployed mode": {
			access:   client.ThirdPartyAccess{Name: "Unseen Vendor", Status: client.ThirdPartyBlocked, FromMode: true},
			contains: "already blocks it",
			excludes: "once it is submitted and deployed",
		},
		"staged mode": {
			access:   client.ThirdPartyAccess{Name: "Unseen Vendor", Status: client.ThirdPartyBlocked, FromMode: true, Pending: true},
			contains: "will block it once it is submitted and deployed",
			excludes: "already blocks it",
		},
		"recorded block": {
			access: client.ThirdPartyAccess{Name: "Unseen Vendor", Status: client.ThirdPartyBlocked},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			diags := blockedOnlyByModeWarning(scope, "tp-unseen", thirdPartyAccessBlocked, &tc.access)
			if diags.HasError() {
				t.Fatalf("must warn, not fail: %s", diags)
			}
			if tc.contains == "" {
				if len(diags) != 0 {
					t.Errorf("unexpected diagnostics: %s", diags)
				}
				return
			}
			if diags.WarningsCount() != 1 {
				t.Fatalf("got %d warnings, want 1", diags.WarningsCount())
			}
			detail := diags[0].Detail()
			for _, want := range []string{tc.contains, "Unseen Vendor", "tp-unseen", scope} {
				if !strings.Contains(detail, want) {
					t.Errorf("detail %q does not mention %q", detail, want)
				}
			}
			if strings.Contains(detail, tc.excludes) {
				t.Errorf("detail %q must not say %q", detail, tc.excludes)
			}
		})
	}
}
