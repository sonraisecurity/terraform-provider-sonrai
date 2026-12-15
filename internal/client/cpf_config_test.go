package client

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const cpfConfigsResponse = `{"data":{"CPFConfigs":{"items":[
  {"key":"zombie_threshold_days","value":"90","defaultValue":"90","label":"Zombie Threshold",
   "description":"d","location":"General > Baselines","type":"integer","unit":"days","uiUnit":null,"deprecated":false},
  {"key":"reanimate_cooldown_days","value":"0","defaultValue":"0","location":null,"type":"integer","unit":"days"},
  {"key":"exception_clawback_enabled","value":"false","location":"General > Baselines","type":"boolean","deprecated":true},
  {"key":"chatops_addendum","value":"hello","defaultValue":null,"location":"Chat Ops","type":"text"},
  {"key":"max_jit_session_grant_period_hrs","value":"12","defaultValue":"12",
   "location":"General > Permission on Demand","type":"integer","unit":"hours"},
  {"key":"byor_priority","value":"aa","location":"","type":"enum"}
]}}}`

func cpfResponder(call gqlCall) string {
	switch operation(call) {
	case "CPFConfigs":
		return cpfConfigsResponse
	case "UpdateCPFConfigs", "ResetCPFConfig", "UpdateScopedCPFConfigs", "ResetScopedCPFConfig":
		return `{"data":{"` + operation(call) + `":{"success":true}}}`
	case "ScopedCPFConfigs":
		return `{"data":{"ScopedCPFConfigs":{"items":[
			{"scope":"aws/r-abcd/111111111111","key":"auto_quarantine_days","value":"45"}]}}}`
	case "EffectiveScopedCPFConfigs":
		return `{"data":{"EffectiveScopedCPFConfigs":{"items":[
			{"key":"max_jit_session_grant_period_hrs","value":"12","sourceScope":null,"inherited":false},
			{"key":"auto_quarantine_enabled","value":"true","sourceScope":"aws/r-abcd","inherited":true},
			{"key":"something_new","value":"1"}]}}}`
	}
	return `{"errors":[{"message":"unexpected operation"}]}`
}

func TestCPFSettingsListsOnlyWhatTheSettingsScreenShows(t *testing.T) {
	c := gqlClient(t, nil, cpfResponder)
	settings, err := c.CPFSettings(context.Background())
	if err != nil {
		t.Fatalf("CPFSettings: %v", err)
	}
	var keys []string
	for _, setting := range settings {
		keys = append(keys, setting.Key)
	}
	want := "chatops_addendum,max_jit_session_grant_period_hrs,zombie_threshold_days"
	if got := strings.Join(keys, ","); got != want {
		t.Errorf("keys = %s, want %s: no location and deprecated must be left out", got, want)
	}

	for _, hidden := range []string{"reanimate_cooldown_days", "exception_clawback_enabled", "byor_priority", "nope"} {
		if _, err := c.CPFSetting(context.Background(), hidden); !errors.Is(err, ErrNotFound) {
			t.Errorf("CPFSetting(%q) = %v, want ErrNotFound", hidden, err)
		}
	}
}

func TestSetCPFSettingRefusesWhatTheScreenDoesNotShow(t *testing.T) {
	var calls []gqlCall
	c := gqlClient(t, &calls, cpfResponder)
	ctx := context.Background()

	for _, hidden := range []string{"reanimate_cooldown_days", "exception_clawback_enabled", "byor_priority"} {
		if err := c.SetCPFSetting(ctx, hidden, "1"); !errors.Is(err, ErrNotFound) {
			t.Errorf("SetCPFSetting(%q) = %v, want ErrNotFound", hidden, err)
		}
		if err := c.ResetCPFSetting(ctx, hidden); !errors.Is(err, ErrNotFound) {
			t.Errorf("ResetCPFSetting(%q) = %v, want ErrNotFound", hidden, err)
		}
	}
	if err := c.SetCPFSetting(ctx, "zombie_threshold_days", "0"); err == nil {
		t.Error("an out-of-range value should be refused before it is sent")
	}
	for _, call := range calls {
		if op := operation(call); op != "CPFConfigs" {
			t.Errorf("a refused change sent %s", op)
		}
	}
}

func TestSetCPFSettingSendsKeyAndValueOnly(t *testing.T) {
	var calls []gqlCall
	c := gqlClient(t, &calls, cpfResponder)
	ctx := context.Background()

	if err := c.SetCPFSetting(ctx, "zombie_threshold_days", "120"); err != nil {
		t.Fatalf("SetCPFSetting: %v", err)
	}
	last := calls[len(calls)-1]
	if operation(last) != "UpdateCPFConfigs" {
		t.Fatalf("last call was %s", operation(last))
	}
	configs := last.Variables["input"].(map[string]any)["cpfConfigs"].([]any)
	if len(configs) != 1 {
		t.Fatalf("sent %d configs, want 1", len(configs))
	}
	sent := configs[0].(map[string]any)
	if sent["key"] != "zombie_threshold_days" || sent["value"] != "120" {
		t.Errorf("unexpected config: %v", sent)
	}
	if _, has := sent["defaultValue"]; has {
		t.Error("defaultValue must not be sent: it would rewrite the setting's default")
	}

	if err := c.ResetCPFSetting(ctx, "zombie_threshold_days"); err != nil {
		t.Fatalf("ResetCPFSetting: %v", err)
	}
	last = calls[len(calls)-1]
	if operation(last) != "ResetCPFConfig" || last.Variables["key"] != "zombie_threshold_days" {
		t.Errorf("unexpected reset: %s %v", operation(last), last.Variables)
	}
}

func TestScopedCPFSettings(t *testing.T) {
	var calls []gqlCall
	c := gqlClient(t, &calls, cpfResponder)
	ctx := context.Background()

	value, set, err := c.ScopedCPFOverride(ctx, "aws/r-abcd/111111111111", "auto_quarantine_days")
	if err != nil || !set || value != "45" {
		t.Errorf("ScopedCPFOverride = %q, %v, %v", value, set, err)
	}
	// The response names another scope, so this one sets nothing.
	_, set, err = c.ScopedCPFOverride(ctx, "aws/r-abcd/222222222222", "auto_quarantine_days")
	if err != nil || set {
		t.Errorf("a row for another scope was taken as this scope's: %v, %v", set, err)
	}
	if _, _, err := c.ScopedCPFOverride(ctx, "aws/r-abcd", "zombie_threshold_days"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an organization-wide key is not a per-scope setting: %v", err)
	}

	effective, err := c.EffectiveScopedCPFSettings(ctx, "aws/r-abcd/111111111111")
	if err != nil {
		t.Fatalf("EffectiveScopedCPFSettings: %v", err)
	}
	if len(effective) != 2 || effective[0].Key != "auto_quarantine_enabled" || !effective[0].Inherited ||
		effective[0].SourceScope != "aws/r-abcd" || effective[1].SourceScope != "" {
		t.Errorf("unexpected effective settings: %+v", effective)
	}

	before := len(calls)
	if err := c.SetScopedCPFSetting(ctx, "aws/r-abcd", "zombie_threshold_days", "5"); !errors.Is(err, ErrNotFound) {
		t.Errorf("setting an organization-wide key at a scope = %v, want ErrNotFound", err)
	}
	if err := c.SetScopedCPFSetting(ctx, "", "auto_quarantine_days", "5"); err == nil {
		t.Error("setting without a scope should be refused")
	}
	if err := c.SetScopedCPFSetting(ctx, "aws/r-abcd", "auto_quarantine_enabled", "yes"); err == nil {
		t.Error("a boolean must be true or false")
	}
	if err := c.ResetScopedCPFSetting(ctx, "", "auto_quarantine_days"); err == nil {
		t.Error("resetting without a scope should be refused")
	}
	if len(calls) != before {
		t.Errorf("a refused change reached the platform")
	}

	if err := c.SetScopedCPFSetting(ctx, "aws/r-abcd/111111111111", "max_jit_session_grant_period_hrs", "48"); err != nil {
		t.Fatalf("SetScopedCPFSetting: %v", err)
	}
	sent := calls[len(calls)-1].Variables["input"].(map[string]any)["scopedCpfConfigs"].([]any)[0].(map[string]any)
	if sent["scope"] != "aws/r-abcd/111111111111" || sent["key"] != "max_jit_session_grant_period_hrs" || sent["value"] != "48" {
		t.Errorf("unexpected scoped config: %v", sent)
	}
	if err := c.ResetScopedCPFSetting(ctx, "aws/r-abcd/111111111111", "auto_quarantine_days"); err != nil {
		t.Fatalf("ResetScopedCPFSetting: %v", err)
	}
}

func TestValidateCPFValue(t *testing.T) {
	cases := []struct {
		key, valueType, unit, value string
		scoped, ok                  bool
	}{
		{"send_drift_notification", CPFTypeBoolean, "", "true", false, true},
		{"send_drift_notification", CPFTypeBoolean, "", "false", false, true},
		{"send_drift_notification", CPFTypeBoolean, "", "TRUE", false, false},
		{"send_drift_notification", CPFTypeBoolean, "", "1", false, false},
		{"send_drift_notification", CPFTypeBoolean, "", "", false, false},
		{"zombie_threshold_days", CPFTypeInteger, CPFUnitDays, "90", false, true},
		{"zombie_threshold_days", CPFTypeInteger, CPFUnitDays, "0", false, false},
		{"zombie_threshold_days", CPFTypeInteger, CPFUnitDays, "3651", false, false},
		{"zombie_threshold_days", CPFTypeInteger, CPFUnitDays, "9.5", false, false},
		{"zombie_threshold_days", CPFTypeInteger, CPFUnitDays, "090", false, false},
		{"zombie_threshold_days", CPFTypeInteger, CPFUnitDays, "+90", false, false},
		{"zombie_threshold_days", CPFTypeInteger, CPFUnitDays, " 90", false, false},
		{"pond_request_ttl_in_sec", CPFTypeInteger, CPFUnitSeconds, "31536000", false, true},
		{"pond_request_ttl_in_sec", CPFTypeInteger, CPFUnitSeconds, "31536001", false, false},
		{"max_pond_session_grant_period_hrs", CPFTypeInteger, CPFUnitHours, "0", false, true},
		{"max_pond_session_grant_period_hrs", CPFTypeInteger, CPFUnitHours, "8761", true, false},
		{"max_jit_session_grant_period_hrs", CPFTypeInteger, CPFUnitHours, "0", false, false},
		{"max_jit_session_grant_period_hrs", CPFTypeInteger, CPFUnitHours, "24", false, true},
		{"max_jit_session_grant_period_hrs", CPFTypeInteger, CPFUnitHours, "25", false, false},
		{"max_jit_session_grant_period_hrs", CPFTypeInteger, CPFUnitHours, "25", true, true},
		{"schedule_confirmation_lead_time_mins", CPFTypeInteger, CPFUnitMinutes, "1440", false, true},
		{"schedule_confirmation_lead_time_mins", CPFTypeInteger, CPFUnitMinutes, "1441", false, false},
		{"some_count", CPFTypeInteger, "", "5", false, true},
		{"some_count", CPFTypeInteger, "", "-5", false, false},
		{"chatops_addendum", CPFTypeText, "", "anything at all\nwith lines", false, true},
		{"chatops_addendum", CPFTypeText, "", strings.Repeat("x", 1200), false, true},
		{"chatops_addendum", CPFTypeText, "", strings.Repeat("x", 1201), false, false},
		{"chatops_addendum", CPFTypeText, "", "bad\xff", false, false},
		{"byor_priority", "enum", "", "aa", false, false},
		{"untyped", "", "", "x", false, false},
	}
	for _, tc := range cases {
		err := ValidateCPFValue(tc.key, tc.valueType, tc.unit, tc.value, tc.scoped)
		if (err == nil) != tc.ok {
			t.Errorf("ValidateCPFValue(%s, %q, scoped=%v) = %v, want ok=%v", tc.key, tc.value, tc.scoped, err, tc.ok)
		}
	}
}

func TestScopedCPFSettingDefinitionsAreSortedAndCopied(t *testing.T) {
	defs := ScopedCPFSettingDefinitions()
	for i := 1; i < len(defs); i++ {
		if defs[i-1].Key >= defs[i].Key {
			t.Errorf("definitions are not sorted by key: %s before %s", defs[i-1].Key, defs[i].Key)
		}
	}
	defs[0].Key = "changed"
	if ScopedCPFSettingDefinitions()[0].Key == "changed" {
		t.Error("the returned slice shares the package's own")
	}
}

func TestScopedCPFOverridesListsKnownKeysSorted(t *testing.T) {
	c := gqlClient(t, nil, func(call gqlCall) string {
		return `{"data":{"ScopedCPFConfigs":{"items":[
			{"scope":"aws/r-abcd/222222222222","key":"auto_quarantine_days","value":"30"},
			{"scope":"aws/r-abcd","key":"max_jit_session_grant_period_hrs","value":"8"},
			{"scope":"aws/r-abcd","key":"auto_quarantine_enabled","value":"true"},
			{"scope":"aws/r-abcd","key":"not_one_of_ours","value":"1"},
			{"scope":"","key":"auto_quarantine_days","value":"1"}]}}}`
	})
	overrides, err := c.ScopedCPFOverrides(context.Background())
	if err != nil {
		t.Fatalf("ScopedCPFOverrides: %v", err)
	}
	var got []string
	for _, o := range overrides {
		got = append(got, o.Scope+" "+o.Key+"="+o.Value)
	}
	want := "aws/r-abcd auto_quarantine_enabled=true|aws/r-abcd max_jit_session_grant_period_hrs=8|" +
		"aws/r-abcd/222222222222 auto_quarantine_days=30"
	if strings.Join(got, "|") != want {
		t.Errorf("got %s", strings.Join(got, "|"))
	}
}
