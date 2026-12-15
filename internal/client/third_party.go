package client

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// Third-party modes a scope reports. MIXED appears at a container whose
// accounts disagree, and is never something a scope can be set to.
const (
	ThirdPartyModeGranted = "DEFAULT_GRANTED"
	ThirdPartyModeBlocked = "DEFAULT_BLOCKED"
	ThirdPartyModeMixed   = "MIXED"
)

// Access states one third party reports at a scope.
const (
	ThirdPartyGranted = "GRANTED"
	ThirdPartyBlocked = "BLOCKED"
)

const thirdPartyModeQuery = `
query thirdPartyModeStatus($scope: String!) {
  ThirdPartyModeStatus(where: {scope: {op: EQ, value: $scope}}) {
    state
    pending
  }
}`

// No limit, offset or orderBy, deliberately. The platform appends third
// parties that have an access decision but no observed access only to an
// unpaginated request, and a third party blocked before it ever got in is
// exactly that.
const thirdPartiesQuery = `
query thirdParties($scope: String!) {
  ThirdParties(where: {scope: {op: EQ, value: $scope}}) {
    items {
      thirdPartyId
      thirdPartyFriendlyName
      thirdPartyAccounts
      status { state pending }
      source
      displayOnly
    }
  }
}`

const thirdPartyCatalogQuery = `
query thirdPartyCatalog {
  ListThirdParties {
    items {
      thirdPartyId
      thirdPartyFriendlyName
    }
  }
}`

const setThirdPartyModeMutation = `
mutation setThirdPartyMode($mode: ThirdPartyAccessMode!, $scope: String!) {
  SetThirdPartyControlMode(input: {mode: $mode, scope: $scope}) {
    success
  }
}`

const allowThirdPartyMutation = `
mutation allowThirdParty($input: ThirdPartyAccessInput!) {
  AllowThirdPartyAccess(input: $input) {
    success
  }
}`

const denyThirdPartyMutation = `
mutation denyThirdParty($input: ThirdPartyAccessInput!) {
  DenyThirdPartyAccess(input: $input) {
    success
  }
}`

// ThirdPartyMode is what a scope does with third parties nobody has decided
// on.
type ThirdPartyMode struct {
	State   string
	Pending bool
}

// ThirdParty is one third party as seen from one scope.
type ThirdParty struct {
	ID   string
	Name string
	// AccountIDs are the third party's own cloud accounts, not the customer
	// accounts it reaches.
	AccountIDs []string
	Status     string
	Pending    bool
	Source     string
	// DisplayOnly marks a third party the platform lists but refuses to
	// control.
	DisplayOnly bool
}

// ThirdPartyAccess is one third party's access at one scope, whether or not
// the scope lists it.
type ThirdPartyAccess struct {
	Name        string
	Status      string
	Pending     bool
	DisplayOnly bool
	// FromMode marks an access inferred from the scope's mode because the
	// scope does not list the third party.
	FromMode bool
}

// ThirdPartyMode reads the third-party mode at scope.
func (c *Client) ThirdPartyMode(ctx context.Context, scope string) (*ThirdPartyMode, error) {
	cached, err := c.cache.get(ctx, cacheKey("third-party-mode", scope), func(ctx context.Context) (any, error) {
		var out struct {
			ThirdPartyModeStatus struct {
				State   string `json:"state"`
				Pending bool   `json:"pending"`
			} `json:"ThirdPartyModeStatus"`
		}
		if err := c.Execute(ctx, thirdPartyModeQuery, map[string]any{"scope": scope}, &out); err != nil {
			return nil, err
		}
		return ThirdPartyMode{
			State:   normalizeStatus(out.ThirdPartyModeStatus.State),
			Pending: out.ThirdPartyModeStatus.Pending,
		}, nil
	})
	if err != nil {
		return nil, err
	}
	mode := cached.(ThirdPartyMode)
	return &mode, nil
}

// SetThirdPartyMode stages mode for every account at or under scope.
//
// applyAtScope is never sent, which is how the console sets a mode: the
// change expands to the accounts present now. An account that joins later
// keeps the default, and the scope then reads MIXED.
//
// Safe to retry: an account already in the mode is skipped.
func (c *Client) SetThirdPartyMode(ctx context.Context, scope, mode string) error {
	var out struct {
		SetThirdPartyControlMode struct {
			Success bool `json:"success"`
		} `json:"SetThirdPartyControlMode"`
	}
	vars := map[string]any{"mode": mode, "scope": scope}
	if err := c.Execute(ctx, setThirdPartyModeMutation, vars, &out); err != nil {
		return err
	}
	if !out.SetThirdPartyControlMode.Success {
		return fmt.Errorf("SetThirdPartyControlMode reported failure for %s at %s", mode, scope)
	}
	return nil
}

// ThirdParties lists the third parties visible at scope, sorted by id.
func (c *Client) ThirdParties(ctx context.Context, scope string) ([]ThirdParty, error) {
	cached, err := c.cache.get(ctx, cacheKey("third-parties", scope), func(ctx context.Context) (any, error) {
		return c.fetchThirdParties(ctx, scope)
	})
	if err != nil {
		return nil, err
	}
	return append([]ThirdParty(nil), cached.([]ThirdParty)...), nil
}

func (c *Client) fetchThirdParties(ctx context.Context, scope string) ([]ThirdParty, error) {
	var out struct {
		ThirdParties struct {
			Items []struct {
				ID         string   `json:"thirdPartyId"`
				Name       string   `json:"thirdPartyFriendlyName"`
				AccountIDs []string `json:"thirdPartyAccounts"`
				Status     struct {
					State   string `json:"state"`
					Pending bool   `json:"pending"`
				} `json:"status"`
				Source      string `json:"source"`
				DisplayOnly bool   `json:"displayOnly"`
			} `json:"items"`
		} `json:"ThirdParties"`
	}
	if err := c.Execute(ctx, thirdPartiesQuery, map[string]any{"scope": scope}, &out); err != nil {
		return nil, err
	}

	seen := make(map[string]struct{}, len(out.ThirdParties.Items))
	parties := make([]ThirdParty, 0, len(out.ThirdParties.Items))
	for _, item := range out.ThirdParties.Items {
		if item.ID == "" {
			continue
		}
		if _, dup := seen[item.ID]; dup {
			continue
		}
		seen[item.ID] = struct{}{}
		accountIDs := append([]string{}, item.AccountIDs...)
		sort.Strings(accountIDs)
		parties = append(parties, ThirdParty{
			ID:          item.ID,
			Name:        item.Name,
			AccountIDs:  accountIDs,
			Status:      normalizeStatus(item.Status.State),
			Pending:     item.Status.Pending,
			Source:      item.Source,
			DisplayOnly: item.DisplayOnly,
		})
	}
	sort.Slice(parties, func(i, j int) bool { return parties[i].ID < parties[j].ID })
	return parties, nil
}

// ThirdPartyAccess returns one third party's access at scope, or ErrNotFound
// when the organization has no such third party.
//
// A scope lists only the third parties seen reaching it or decided on there.
// One it does not list still has an answer -- whatever the scope's mode gives
// a third party nobody has decided on -- and that is the answer a caller
// blocking a third party ahead of time needs.
func (c *Client) ThirdPartyAccess(ctx context.Context, scope, thirdPartyID string) (*ThirdPartyAccess, error) {
	parties, err := c.ThirdParties(ctx, scope)
	if err != nil {
		return nil, err
	}
	for _, party := range parties {
		if party.ID == thirdPartyID {
			return &ThirdPartyAccess{
				Name:        party.Name,
				Status:      party.Status,
				Pending:     party.Pending,
				DisplayOnly: party.DisplayOnly,
			}, nil
		}
	}

	name, err := c.thirdPartyName(ctx, thirdPartyID)
	if err != nil {
		return nil, err
	}
	mode, err := c.ThirdPartyMode(ctx, scope)
	if err != nil {
		return nil, err
	}
	access := &ThirdPartyAccess{Name: name, Pending: mode.Pending, FromMode: true}
	switch mode.State {
	case ThirdPartyModeGranted:
		access.Status = ThirdPartyGranted
	case ThirdPartyModeBlocked:
		access.Status = ThirdPartyBlocked
	default:
		access.Status = mode.State
	}
	return access, nil
}

func (c *Client) thirdPartyName(ctx context.Context, thirdPartyID string) (string, error) {
	cached, err := c.cache.get(ctx, cacheKey("third-party-catalog"), func(ctx context.Context) (any, error) {
		var out struct {
			ListThirdParties struct {
				Items []struct {
					ID   string `json:"thirdPartyId"`
					Name string `json:"thirdPartyFriendlyName"`
				} `json:"items"`
			} `json:"ListThirdParties"`
		}
		if err := c.Execute(ctx, thirdPartyCatalogQuery, nil, &out); err != nil {
			return nil, err
		}
		names := make(map[string]string, len(out.ListThirdParties.Items))
		for _, item := range out.ListThirdParties.Items {
			names[item.ID] = item.Name
		}
		return names, nil
	})
	if err != nil {
		return "", err
	}
	name, ok := cached.(map[string]string)[thirdPartyID]
	if !ok {
		return "", fmt.Errorf("%w: third party %q", ErrNotFound, thirdPartyID)
	}
	return name, nil
}

// AllowThirdParty stages a grant for thirdPartyID at scope.
//
// Sent once, never retried, and only to be called when the third party does
// not already read GRANTED: the platform withdraws a staged change when asked
// for it a second time, so a repeat undoes the first.
//
// It also answers success without staging anything for a third party it
// refuses to control, so a caller has to read the status back.
func (c *Client) AllowThirdParty(ctx context.Context, scope, thirdPartyID string) error {
	var out struct {
		AllowThirdPartyAccess struct {
			Success bool `json:"success"`
		} `json:"AllowThirdPartyAccess"`
	}
	if err := c.ExecuteOnce(ctx, allowThirdPartyMutation, thirdPartyAccessInput(scope, thirdPartyID), &out); err != nil {
		return err
	}
	if !out.AllowThirdPartyAccess.Success {
		return fmt.Errorf("AllowThirdPartyAccess reported failure for %s at %s", thirdPartyID, scope)
	}
	return nil
}

// DenyThirdParty stages a block for thirdPartyID at scope, with the same
// caveats as AllowThirdParty.
func (c *Client) DenyThirdParty(ctx context.Context, scope, thirdPartyID string) error {
	var out struct {
		DenyThirdPartyAccess struct {
			Success bool `json:"success"`
		} `json:"DenyThirdPartyAccess"`
	}
	if err := c.ExecuteOnce(ctx, denyThirdPartyMutation, thirdPartyAccessInput(scope, thirdPartyID), &out); err != nil {
		return err
	}
	if !out.DenyThirdPartyAccess.Success {
		return fmt.Errorf("DenyThirdPartyAccess reported failure for %s at %s", thirdPartyID, scope)
	}
	return nil
}

func thirdPartyAccessInput(scope, thirdPartyID string) map[string]any {
	return map[string]any{"input": map[string]any{
		"scope":        scope,
		"thirdPartyId": thirdPartyID,
		"applyAtScope": false,
	}}
}

func normalizeStatus(status string) string {
	return strings.ToUpper(strings.TrimSpace(status))
}
