package client

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"unicode/utf8"
)

// Value types a Cloud Permissions Firewall setting reports.
const (
	CPFTypeBoolean = "boolean"
	CPFTypeInteger = "integer"
	CPFTypeText    = "text"
)

// Units an integer setting is stored in.
const (
	CPFUnitSeconds = "seconds"
	CPFUnitMinutes = "minutes"
	CPFUnitHours   = "hours"
	CPFUnitDays    = "days"
)

// Settings whose limits differ from the ones their unit implies.
const (
	cpfMaxJitGrantHours        = "max_jit_session_grant_period_hrs"
	cpfMaxPodGrantHours        = "max_pond_session_grant_period_hrs"
	cpfScheduleLeadTimeMinutes = "schedule_confirmation_lead_time_mins"
	cpfZombieThresholdDays     = "zombie_threshold_days"
	cpfAutoQuarantineEnabled   = "auto_quarantine_enabled"
	cpfAutoQuarantineDays      = "auto_quarantine_days"
)

const (
	// The platform's own ceiling on any setting's value.
	cpfMaxValueLength = 1200
	// One page is every setting the platform has, several times over. A full
	// page means the list was cut, and a cut list would hide a setting.
	cpfSettingsPageSize = 500
)

const cpfConfigsQuery = `
query cpfConfigs($limit: Long) {
  CPFConfigs {
    items(orderBy: [{key: {order: ASC}}], limit: $limit) {
      key
      value
      defaultValue
      label
      description
      location
      type
      unit
      uiUnit
      deprecated
    }
  }
}`

const updateCPFConfigsMutation = `
mutation updateCPFConfigs($input: UpdateCPFConfigsInput!) {
  UpdateCPFConfigs(input: $input) {
    success
  }
}`

const resetCPFConfigMutation = `
mutation resetCPFConfig($key: String!) {
  ResetCPFConfig(input: {key: $key}) {
    success
  }
}`

const scopedCPFConfigQuery = `
query scopedCPFConfig($scope: String!, $key: String!) {
  ScopedCPFConfigs(where: {scope: {op: EQ, value: $scope}, key: {op: EQ, value: $key}}) {
    items(limit: 2) {
      scope
      key
      value
    }
  }
}`

const scopedCPFOverridesQuery = `
query scopedCPFOverrides($limit: Long, $offset: Long) {
  ScopedCPFConfigs {
    items(orderBy: [{scope: {order: ASC}}, {key: {order: ASC}}], limit: $limit, offset: $offset) {
      scope
      key
      value
    }
  }
}`

const effectiveScopedCPFConfigsQuery = `
query effectiveScopedCPFConfigs($scope: String!) {
  EffectiveScopedCPFConfigs(input: {scope: $scope}) {
    items {
      key
      value
      sourceScope
      inherited
    }
  }
}`

const updateScopedCPFConfigsMutation = `
mutation updateScopedCPFConfigs($input: UpdateScopedCPFConfigsInput!) {
  UpdateScopedCPFConfigs(input: $input) {
    success
  }
}`

const resetScopedCPFConfigMutation = `
mutation resetScopedCPFConfig($scope: String!, $key: String!) {
  ResetScopedCPFConfig(input: {scope: $scope, key: $key}) {
    success
  }
}`

// CPFSetting is one organization-wide Cloud Permissions Firewall setting.
type CPFSetting struct {
	Key string `json:"key"`
	// Value is the value in effect: the one set, or the default when none is.
	Value        string `json:"value"`
	DefaultValue string `json:"defaultValue"`
	Label        string `json:"label"`
	Description  string `json:"description"`
	// Location is where the console's Settings screen shows the setting. The
	// platform leaves it empty for a setting the screen does not show.
	Location string `json:"location"`
	Type     string `json:"type"`
	// Unit is what Value is stored in. UIUnit is what the console displays it
	// in, when that differs.
	Unit       string `json:"unit"`
	UIUnit     string `json:"uiUnit"`
	Deprecated bool   `json:"deprecated"`
}

// ScopedCPFSettingDefinition describes a setting that is set per scope.
//
// The platform has no listing of these that says which ones its console
// offers, so the set is carried here. Every key the platform defines today is
// one the console reads or writes.
type ScopedCPFSettingDefinition struct {
	Key         string
	Label       string
	Description string
	Type        string
	Unit        string
	// DefaultValue is what applies when no scope sets the key and it has no
	// FallbackKey. The platform stores no row for a scope set to it.
	DefaultValue string
	// FallbackKey is the organization-wide setting that applies when no scope
	// sets this one.
	FallbackKey string
}

var scopedCPFSettingDefinitions = []ScopedCPFSettingDefinition{
	{
		Key:   cpfAutoQuarantineDays,
		Label: "Auto-quarantine days since last use",
		Description: "How many days an identity must be unused before auto-quarantine treats it as " +
			"a zombie. Read from the scope where auto-quarantine is turned on: only values set at " +
			"that scope or above it count, and the topmost wins.",
		Type:        CPFTypeInteger,
		Unit:        CPFUnitDays,
		FallbackKey: cpfZombieThresholdDays,
	},
	{
		Key:   cpfAutoQuarantineEnabled,
		Label: "Auto-quarantine zombie identities",
		Description: "When true, the platform quarantines the unused identities beneath the scope " +
			"once a day, applying the quarantine directly. The topmost scope that sets it wins, so " +
			"it cannot be turned off beneath a scope that turns it on. AWS and GCP only.",
		Type:         CPFTypeBoolean,
		DefaultValue: "false",
	},
	{
		Key:   cpfMaxJitGrantHours,
		Label: "Maximum Duration for JIT (hours)",
		Description: "Longest JIT grant allowed at the scope. The closest scope that sets it wins. " +
			"Only an administrator of the whole organization may change it.",
		Type:        CPFTypeInteger,
		Unit:        CPFUnitHours,
		FallbackKey: cpfMaxJitGrantHours,
	},
	{
		Key:   cpfMaxPodGrantHours,
		Label: "Maximum Duration for PoD (hours)",
		Description: "Longest Permissions on Demand grant allowed at the scope; 0 means no limit. " +
			"The closest scope that sets it wins. Only an administrator of the whole organization " +
			"may change it.",
		Type:        CPFTypeInteger,
		Unit:        CPFUnitHours,
		FallbackKey: cpfMaxPodGrantHours,
	},
}

// ScopedCPFSettingDefinitions returns the settings that can be set per scope,
// sorted by key.
func ScopedCPFSettingDefinitions() []ScopedCPFSettingDefinition {
	return append([]ScopedCPFSettingDefinition(nil), scopedCPFSettingDefinitions...)
}

// ScopedCPFSettingDefinitionFor returns the definition of a per-scope setting.
func ScopedCPFSettingDefinitionFor(key string) (ScopedCPFSettingDefinition, bool) {
	for _, def := range scopedCPFSettingDefinitions {
		if def.Key == key {
			return def, true
		}
	}
	return ScopedCPFSettingDefinition{}, false
}

// EffectiveScopedCPFSetting is the value of a per-scope setting in effect at
// one scope.
type EffectiveScopedCPFSetting struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	// SourceScope is the scope that sets the value. Empty when none does and
	// the organization-wide setting or the default applies.
	SourceScope string `json:"sourceScope"`
	// Inherited is true when SourceScope is above the scope asked about.
	Inherited bool `json:"inherited"`
}

// CPFSettings lists the organization-wide settings the console's Settings
// screen shows, sorted by key.
//
// The platform holds more settings than these. The rest are internal tuning
// the console never offers, and are deliberately not readable or writable
// through this client.
func (c *Client) CPFSettings(ctx context.Context) ([]CPFSetting, error) {
	cached, err := c.cache.get(ctx, cacheKey("cpf-settings"), func(ctx context.Context) (any, error) {
		return c.fetchCPFSettings(ctx)
	})
	if err != nil {
		return nil, err
	}
	return append([]CPFSetting(nil), cached.([]CPFSetting)...), nil
}

func (c *Client) fetchCPFSettings(ctx context.Context) ([]CPFSetting, error) {
	var out struct {
		CPFConfigs struct {
			Items []CPFSetting `json:"items"`
		} `json:"CPFConfigs"`
	}
	if err := c.Execute(ctx, cpfConfigsQuery, map[string]any{"limit": cpfSettingsPageSize}, &out); err != nil {
		return nil, err
	}
	if len(out.CPFConfigs.Items) >= cpfSettingsPageSize {
		return nil, fmt.Errorf("the platform returned %d or more settings; refusing to report a partial list",
			cpfSettingsPageSize)
	}

	settings := make([]CPFSetting, 0, len(out.CPFConfigs.Items))
	for _, item := range out.CPFConfigs.Items {
		if item.Key == "" || item.Location == "" || item.Deprecated {
			continue
		}
		settings = append(settings, item)
	}
	sort.Slice(settings, func(i, j int) bool { return settings[i].Key < settings[j].Key })
	return settings, nil
}

// CPFSetting returns one organization-wide setting, or ErrNotFound when the
// console's Settings screen does not show a setting with that key.
func (c *Client) CPFSetting(ctx context.Context, key string) (*CPFSetting, error) {
	settings, err := c.CPFSettings(ctx)
	if err != nil {
		return nil, err
	}
	for _, setting := range settings {
		if setting.Key == key {
			return &setting, nil
		}
	}
	return nil, fmt.Errorf("%w: no setting %q on the Settings screen", ErrNotFound, key)
}

// SetCPFSetting changes an organization-wide setting. It takes effect
// immediately; nothing is staged.
//
// The mutation behind this accepts any key the platform holds, including the
// internal ones, so the key is checked against the Settings screen's list
// here, on every call, and never trusted from the caller.
func (c *Client) SetCPFSetting(ctx context.Context, key, value string) error {
	setting, err := c.CPFSetting(ctx, key)
	if err != nil {
		return err
	}
	if err := ValidateCPFValue(key, setting.Type, setting.Unit, value, false); err != nil {
		return err
	}

	var out struct {
		UpdateCPFConfigs struct {
			Success bool `json:"success"`
		} `json:"UpdateCPFConfigs"`
	}
	vars := map[string]any{"input": map[string]any{
		// defaultValue is left out: sending one rewrites the default.
		"cpfConfigs": []map[string]any{{"key": key, "value": value}},
	}}
	if err := c.Execute(ctx, updateCPFConfigsMutation, vars, &out); err != nil {
		return err
	}
	if !out.UpdateCPFConfigs.Success {
		return fmt.Errorf("UpdateCPFConfigs reported failure for %s", key)
	}
	return nil
}

// ResetCPFSetting returns an organization-wide setting to its default, with
// the same check on the key as SetCPFSetting.
func (c *Client) ResetCPFSetting(ctx context.Context, key string) error {
	if _, err := c.CPFSetting(ctx, key); err != nil {
		return err
	}
	var out struct {
		ResetCPFConfig struct {
			Success bool `json:"success"`
		} `json:"ResetCPFConfig"`
	}
	if err := c.Execute(ctx, resetCPFConfigMutation, map[string]any{"key": key}, &out); err != nil {
		return err
	}
	if !out.ResetCPFConfig.Success {
		return fmt.Errorf("ResetCPFConfig reported failure for %s", key)
	}
	return nil
}

// ScopedCPFOverride returns the value scope itself sets for key. set is false
// when the scope has none and inherits.
func (c *Client) ScopedCPFOverride(ctx context.Context, scope, key string) (value string, set bool, err error) {
	if _, ok := ScopedCPFSettingDefinitionFor(key); !ok {
		return "", false, fmt.Errorf("%w: %q is not a per-scope setting", ErrNotFound, key)
	}
	var out struct {
		ScopedCPFConfigs struct {
			Items []struct {
				Scope string `json:"scope"`
				Key   string `json:"key"`
				Value string `json:"value"`
			} `json:"items"`
		} `json:"ScopedCPFConfigs"`
	}
	vars := map[string]any{"scope": scope, "key": key}
	if err := c.Execute(ctx, scopedCPFConfigQuery, vars, &out); err != nil {
		return "", false, err
	}
	for _, item := range out.ScopedCPFConfigs.Items {
		if item.Scope == scope && item.Key == key {
			return item.Value, true, nil
		}
	}
	return "", false, nil
}

// ScopedCPFOverride is one value a scope sets for itself.
type ScopedCPFOverride struct {
	Scope string `json:"scope"`
	Key   string `json:"key"`
	Value string `json:"value"`
}

const scopedCPFOverridesMaxPages = 40

// ScopedCPFOverrides lists every per-scope setting set anywhere in the
// organization that the caller can see, sorted by scope and key.
func (c *Client) ScopedCPFOverrides(ctx context.Context) ([]ScopedCPFOverride, error) {
	var all []ScopedCPFOverride
	for page := 0; page < scopedCPFOverridesMaxPages; page++ {
		var out struct {
			ScopedCPFConfigs struct {
				Items []ScopedCPFOverride `json:"items"`
			} `json:"ScopedCPFConfigs"`
		}
		vars := map[string]any{"limit": cpfSettingsPageSize, "offset": page * cpfSettingsPageSize}
		if err := c.Execute(ctx, scopedCPFOverridesQuery, vars, &out); err != nil {
			return nil, err
		}
		for _, item := range out.ScopedCPFConfigs.Items {
			if _, ok := ScopedCPFSettingDefinitionFor(item.Key); ok && item.Scope != "" {
				all = append(all, item)
			}
		}
		if len(out.ScopedCPFConfigs.Items) < cpfSettingsPageSize {
			sort.SliceStable(all, func(i, j int) bool {
				if all[i].Scope != all[j].Scope {
					return all[i].Scope < all[j].Scope
				}
				return all[i].Key < all[j].Key
			})
			return all, nil
		}
	}
	return nil, fmt.Errorf("more than %d per-scope settings; refusing to report a partial list",
		cpfSettingsPageSize*scopedCPFOverridesMaxPages)
}

// EffectiveScopedCPFSettings returns the value of every per-scope setting in
// effect at scope, sorted by key.
func (c *Client) EffectiveScopedCPFSettings(ctx context.Context, scope string) ([]EffectiveScopedCPFSetting, error) {
	var out struct {
		EffectiveScopedCPFConfigs struct {
			Items []EffectiveScopedCPFSetting `json:"items"`
		} `json:"EffectiveScopedCPFConfigs"`
	}
	if err := c.Execute(ctx, effectiveScopedCPFConfigsQuery, map[string]any{"scope": scope}, &out); err != nil {
		return nil, err
	}
	settings := make([]EffectiveScopedCPFSetting, 0, len(out.EffectiveScopedCPFConfigs.Items))
	for _, item := range out.EffectiveScopedCPFConfigs.Items {
		if _, ok := ScopedCPFSettingDefinitionFor(item.Key); ok {
			settings = append(settings, item)
		}
	}
	sort.Slice(settings, func(i, j int) bool { return settings[i].Key < settings[j].Key })
	return settings, nil
}

// SetScopedCPFSetting sets key at scope. It takes effect immediately; nothing
// is staged.
//
// The platform stores no row for a value equal to the setting's default, so
// setting auto_quarantine_enabled to false leaves the scope with no override.
func (c *Client) SetScopedCPFSetting(ctx context.Context, scope, key, value string) error {
	def, ok := ScopedCPFSettingDefinitionFor(key)
	if !ok {
		return fmt.Errorf("%w: %q is not a per-scope setting", ErrNotFound, key)
	}
	if scope == "" {
		return fmt.Errorf("refusing to set %s without a scope", key)
	}
	if err := ValidateCPFValue(key, def.Type, def.Unit, value, true); err != nil {
		return err
	}

	var out struct {
		UpdateScopedCPFConfigs struct {
			Success bool `json:"success"`
		} `json:"UpdateScopedCPFConfigs"`
	}
	vars := map[string]any{"input": map[string]any{
		"scopedCpfConfigs": []map[string]any{{"scope": scope, "key": key, "value": value}},
	}}
	if err := c.Execute(ctx, updateScopedCPFConfigsMutation, vars, &out); err != nil {
		return err
	}
	if !out.UpdateScopedCPFConfigs.Success {
		return fmt.Errorf("UpdateScopedCPFConfigs reported failure for %s at %s", key, scope)
	}
	return nil
}

// ResetScopedCPFSetting removes what scope sets for key, so it inherits again.
func (c *Client) ResetScopedCPFSetting(ctx context.Context, scope, key string) error {
	if _, ok := ScopedCPFSettingDefinitionFor(key); !ok {
		return fmt.Errorf("%w: %q is not a per-scope setting", ErrNotFound, key)
	}
	if scope == "" {
		return fmt.Errorf("refusing to reset %s without a scope", key)
	}
	var out struct {
		ResetScopedCPFConfig struct {
			Success bool `json:"success"`
		} `json:"ResetScopedCPFConfig"`
	}
	vars := map[string]any{"scope": scope, "key": key}
	if err := c.Execute(ctx, resetScopedCPFConfigMutation, vars, &out); err != nil {
		return err
	}
	if !out.ResetScopedCPFConfig.Success {
		return fmt.Errorf("ResetScopedCPFConfig reported failure for %s at %s", key, scope)
	}
	return nil
}

var cpfUnitBounds = map[string][2]int64{
	CPFUnitSeconds: {1, 31536000},
	CPFUnitMinutes: {1, 525600},
	CPFUnitHours:   {1, 8760},
	CPFUnitDays:    {1, 3650},
}

// ValidateCPFValue checks value against a setting's type and limits before it
// is sent. scoped says the value is for one scope and not the organization.
//
// The platform validates as well, and is the authority. Checking here lets a
// plan fail on a bad value, and enforces the limits the console applies that
// the mutation behind an organization-wide setting does not.
func ValidateCPFValue(key, valueType, unit, value string, scoped bool) error {
	// An empty value is how the platform is told to fall back to the default.
	// That is what destroying the resource is for, so it is not a value.
	if value == "" {
		return fmt.Errorf("%s needs a value; remove the resource to return it to its default", key)
	}
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > cpfMaxValueLength {
		return fmt.Errorf("%s must be valid text of at most %d characters", key, cpfMaxValueLength)
	}

	switch valueType {
	case CPFTypeBoolean:
		if value != "true" && value != "false" {
			return fmt.Errorf("%s must be \"true\" or \"false\"", key)
		}
		return nil
	case CPFTypeText:
		return nil
	case CPFTypeInteger:
	default:
		return fmt.Errorf("%s has type %q, which this provider does not know how to set", key, valueType)
	}

	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || strconv.FormatInt(parsed, 10) != value {
		return fmt.Errorf("%s must be a whole number written in digits, got %q", key, value)
	}

	low, high, bounded := int64(0), int64(0), false
	if bounds, ok := cpfUnitBounds[unit]; ok {
		low, high, bounded = bounds[0], bounds[1], true
	}
	switch {
	case key == cpfMaxPodGrantHours:
		low = 0
	case key == cpfScheduleLeadTimeMinutes:
		low, high, bounded = 1, 1440, true
	case key == cpfMaxJitGrantHours && !scoped:
		high = 24
	}
	if !bounded {
		if parsed < 0 {
			return fmt.Errorf("%s must not be negative", key)
		}
		return nil
	}
	if parsed < low || parsed > high {
		return fmt.Errorf("%s must be between %d and %d %s, got %d", key, low, high, unit, parsed)
	}
	return nil
}
