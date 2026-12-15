package client

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Actions a staged quarantine change carries.
const (
	QuarantineActionAdd    = "ADD"
	QuarantineActionRemove = "REMOVE"
)

// The page cap exists only so a misbehaving API cannot make the loop run
// forever. Reaching it is an error: a truncated list would read as a complete
// one, and an identity missing from it would be planned for quarantine again.
const (
	quarantinePageSize = 500
	quarantineMaxPages = 40
)

const identitiesInQuarantineQuery = `
query identitiesInQuarantine($where: IdentitiesInQuarantineFilter, $limit: Long, $offset: Long) {
  IdentitiesInQuarantine(where: $where) {
    items(orderBy: [{resourceId: {order: ASC}}, {scope: {order: ASC}}], limit: $limit, offset: $offset) {
      resourceId
      name
      account
      scope
      quarantinedBy
      quarantinedByFriendlyName
      quarantinedOn
      inTransaction
    }
  }
}`

const identitiesStagedForQuarantineQuery = `
query identitiesStagedForQuarantine($where: IdentitiesStagedForQuarantineFilter, $limit: Long, $offset: Long) {
  IdentitiesStagedForQuarantine(where: $where) {
    items(orderBy: [{resourceId: {order: ASC}}, {scope: {order: ASC}}, {action: {order: ASC}}], limit: $limit, offset: $offset) {
      resourceId
      name
      account
      scope
      stagedBy
      action
      inTransaction
      transactionId
    }
  }
}`

const changeQuarantineStatusMutation = `
mutation changeQuarantineStatus($input: ChangeQuarantineStatusInput!) {
  ChangeQuarantineStatus(input: $input) {
    success
    count
    transactionId
    scopedAuditMessages { scope message }
  }
}`

const quarantineZombiesAtScopeMutation = `
mutation quarantineZombiesAtScope($input: QuarantineZombiesAtScopeInput!) {
  QuarantineZombiesAtScope(input: $input) {
    success
    count
    transactionId
  }
}`

const reanimateZombiesAtScopeMutation = `
mutation reanimateZombiesAtScope($input: QuarantineZombiesAtScopeInput!) {
  ReanimateZombiesAtScope(input: $input) {
    success
    count
    transactionId
  }
}`

// QuarantinedIdentity is one identity the platform holds in quarantine.
type QuarantinedIdentity struct {
	// ResourceID is the identity's own id: its ARN in AWS.
	ResourceID string `json:"resourceId"`
	Name       string `json:"name"`
	Account    string `json:"account"`
	Scope      string `json:"scope"`
	// QuarantinedBy is the SRN of whoever quarantined it.
	QuarantinedBy     string `json:"quarantinedBy"`
	QuarantinedByName string `json:"quarantinedByFriendlyName"`
	// QuarantinedOn is in milliseconds since the epoch.
	QuarantinedOn int64 `json:"quarantinedOn"`
	InTransaction bool  `json:"inTransaction"`
}

// StagedQuarantine is one quarantine or release that has been staged and not
// yet deployed.
type StagedQuarantine struct {
	ResourceID    string `json:"resourceId"`
	Name          string `json:"name"`
	Account       string `json:"account"`
	Scope         string `json:"scope"`
	StagedBy      string `json:"stagedBy"`
	Action        string `json:"action"`
	InTransaction bool   `json:"inTransaction"`
	TransactionID string `json:"transactionId"`
}

// QuarantineState is everything the platform holds about one identity's
// quarantine.
type QuarantineState struct {
	// Quarantined is nil when the identity is not in quarantine.
	Quarantined *QuarantinedIdentity
	// Staged holds every undeployed change for the identity, whoever staged it.
	Staged []StagedQuarantine
}

// StagedFor reports whether a change with action is staged for the identity.
func (s QuarantineState) StagedFor(action string) bool {
	for _, staged := range s.Staged {
		if staged.Action == action {
			return true
		}
	}
	return false
}

// Deploying reports whether a staged change for the identity has been picked
// up by a transaction that is still running.
func (s QuarantineState) Deploying() bool {
	for _, staged := range s.Staged {
		if staged.InTransaction {
			return true
		}
	}
	return false
}

// QuarantineTarget names one identity to quarantine or release.
type QuarantineTarget struct {
	ResourceID string
	Account    string
	Scope      string
	// Name is what the platform lists the identity as. It names an AWS
	// identity from its ARN itself and takes anyone else's from here.
	Name string
}

type quarantineSnapshot struct {
	quarantined []QuarantinedIdentity
	staged      []StagedQuarantine
}

// QuarantinedIdentities lists the identities in quarantine at scope and
// everything beneath it, sorted by id.
func (c *Client) QuarantinedIdentities(ctx context.Context, scope string) ([]QuarantinedIdentity, error) {
	snapshot, err := c.quarantineUnder(ctx, scope)
	if err != nil {
		return nil, err
	}
	return append([]QuarantinedIdentity(nil), snapshot.quarantined...), nil
}

// StagedQuarantines lists the undeployed quarantine changes at scope and
// everything beneath it, whoever staged them.
func (c *Client) StagedQuarantines(ctx context.Context, scope string) ([]StagedQuarantine, error) {
	snapshot, err := c.quarantineUnder(ctx, scope)
	if err != nil {
		return nil, err
	}
	return append([]StagedQuarantine(nil), snapshot.staged...), nil
}

// QuarantineState reads one identity's quarantine under rootScope.
//
// While reads are shared, every identity under a root is answered from one
// listing of that root. After a write that sharing is off, and listing a whole
// organization to answer for one identity would be wasteful, so the identity
// is asked for by id.
func (c *Client) QuarantineState(ctx context.Context, rootScope, resourceID string) (*QuarantineState, error) {
	var snapshot quarantineSnapshot
	var err error
	if c.cache.enabled() {
		snapshot, err = c.quarantineUnder(ctx, rootScope)
	} else {
		snapshot, err = c.fetchQuarantine(ctx, rootScope, resourceID)
	}
	if err != nil {
		return nil, err
	}

	state := &QuarantineState{}
	for _, identity := range snapshot.quarantined {
		if identity.ResourceID == resourceID {
			found := identity
			state.Quarantined = &found
			break
		}
	}
	for _, staged := range snapshot.staged {
		if staged.ResourceID == resourceID {
			state.Staged = append(state.Staged, staged)
		}
	}
	return state, nil
}

func (c *Client) quarantineUnder(ctx context.Context, scope string) (quarantineSnapshot, error) {
	cached, err := c.cache.get(ctx, cacheKey("quarantine", scope), func(ctx context.Context) (any, error) {
		return c.fetchQuarantine(ctx, scope, "")
	})
	if err != nil {
		return quarantineSnapshot{}, err
	}
	return cached.(quarantineSnapshot), nil
}

// fetchQuarantine reads the quarantined and staged identities at or under
// scope, narrowed to one identity when resourceID is given.
func (c *Client) fetchQuarantine(ctx context.Context, scope, resourceID string) (quarantineSnapshot, error) {
	var snapshot quarantineSnapshot

	quarantined, err := c.quarantinedMatching(ctx, scope, resourceID)
	if err != nil {
		return snapshot, err
	}
	for _, item := range quarantined {
		if scopeWithin(item.Scope, scope) {
			snapshot.quarantined = append(snapshot.quarantined, item)
		}
	}

	err = pageQuarantine(scope, func(limit, offset int) (int, error) {
		var out struct {
			IdentitiesStagedForQuarantine struct {
				Items []StagedQuarantine `json:"items"`
			} `json:"IdentitiesStagedForQuarantine"`
		}
		vars := map[string]any{"where": quarantineFilter(scope, resourceID), "limit": limit, "offset": offset}
		if err := c.Execute(ctx, identitiesStagedForQuarantineQuery, vars, &out); err != nil {
			return 0, err
		}
		for _, item := range out.IdentitiesStagedForQuarantine.Items {
			if scopeWithin(item.Scope, scope) {
				item.Action = normalizeStatus(item.Action)
				snapshot.staged = append(snapshot.staged, item)
			}
		}
		return len(out.IdentitiesStagedForQuarantine.Items), nil
	})
	if err != nil {
		return quarantineSnapshot{}, err
	}

	sort.SliceStable(snapshot.quarantined, func(i, j int) bool {
		return snapshot.quarantined[i].ResourceID < snapshot.quarantined[j].ResourceID
	})
	return snapshot, nil
}

// quarantinedMatching returns every quarantined identity whose scope begins
// with scope. That is a plain prefix match, so "aws/r-abcd" also returns the
// rows of a sibling "aws/r-abcd2"; callers decide which side they want.
func (c *Client) quarantinedMatching(ctx context.Context, scope, resourceID string) ([]QuarantinedIdentity, error) {
	var all []QuarantinedIdentity
	err := pageQuarantine(scope, func(limit, offset int) (int, error) {
		var out struct {
			IdentitiesInQuarantine struct {
				Items []QuarantinedIdentity `json:"items"`
			} `json:"IdentitiesInQuarantine"`
		}
		vars := map[string]any{"where": quarantineFilter(scope, resourceID), "limit": limit, "offset": offset}
		if err := c.Execute(ctx, identitiesInQuarantineQuery, vars, &out); err != nil {
			return 0, err
		}
		all = append(all, out.IdentitiesInQuarantine.Items...)
		return len(out.IdentitiesInQuarantine.Items), nil
	})
	if err != nil {
		return nil, err
	}
	return all, nil
}

func quarantineFilter(scope, resourceID string) map[string]any {
	where := map[string]any{"scope": map[string]any{"op": "STARTS_WITH", "value": scope}}
	if resourceID != "" {
		where["resourceId"] = map[string]any{"op": "EQ", "value": resourceID}
	}
	return where
}

func pageQuarantine(scope string, fetch func(limit, offset int) (int, error)) error {
	for page := 0; page < quarantineMaxPages; page++ {
		count, err := fetch(quarantinePageSize, page*quarantinePageSize)
		if err != nil {
			return err
		}
		if count < quarantinePageSize {
			return nil
		}
	}
	return fmt.Errorf("more than %d quarantine entries under %q; refusing to report a partial list",
		quarantinePageSize*quarantineMaxPages, scope)
}

// scopeWithin reports whether scope is parent or beneath it.
func scopeWithin(scope, parent string) bool {
	return scope == parent || strings.HasPrefix(scope, parent+"/")
}

// QuarantineChange is what the platform did with a request to quarantine or
// release.
type QuarantineChange struct {
	// Count is how many identities the change covers. Zero is not a failure:
	// the platform answers success for an identity it left alone.
	Count int
	// TransactionID is the transaction applying the change. Empty when the
	// platform had nothing to apply.
	TransactionID string
	// Messages are the platform's own account of the change, which is the only
	// place it says why it skipped an identity.
	Messages []string
}

// QuarantineIdentity quarantines target under rootScope. The platform applies
// it in a transaction of its own, queued behind any already running for the
// root; WaitForQuarantineChange waits for that.
//
// Sent once and never retried: a repeat opens a second transaction.
//
// The platform discards every undeployed quarantine change the caller has
// staged, in the console or elsewhere, whenever it applies one directly.
func (c *Client) QuarantineIdentity(ctx context.Context, rootScope string, target QuarantineTarget) (*QuarantineChange, error) {
	return c.changeQuarantineStatus(ctx, rootScope, QuarantineActionAdd, target)
}

// ReleaseIdentity releases target from quarantine, with the same caveats as
// QuarantineIdentity.
//
// A release is applied directly and never staged: a control submission claims
// a staged release and completes without applying it.
func (c *Client) ReleaseIdentity(ctx context.Context, rootScope string, target QuarantineTarget) (*QuarantineChange, error) {
	return c.changeQuarantineStatus(ctx, rootScope, QuarantineActionRemove, target)
}

func (c *Client) changeQuarantineStatus(ctx context.Context, rootScope, action string, target QuarantineTarget) (*QuarantineChange, error) {
	// A release with no identities is how the platform is told to release
	// everything under the root.
	if target.ResourceID == "" || target.Scope == "" {
		return nil, fmt.Errorf("refusing to change quarantine without an identity and its scope")
	}
	if rootScope == "" {
		return nil, fmt.Errorf("refusing to change quarantine without a root scope")
	}

	var out struct {
		ChangeQuarantineStatus struct {
			Success       bool   `json:"success"`
			Count         int64  `json:"count"`
			TransactionID string `json:"transactionId"`
			Messages      []struct {
				Message string `json:"message"`
			} `json:"scopedAuditMessages"`
		} `json:"ChangeQuarantineStatus"`
	}
	vars := map[string]any{"input": map[string]any{
		"identities": []map[string]any{{
			"resourceId": target.ResourceID,
			"account":    target.Account,
			"scope":      target.Scope,
			"name":       target.Name,
		}},
		"action":      action,
		"rootScope":   rootScope,
		"forceStaged": false,
	}}
	if err := c.ExecuteOnce(ctx, changeQuarantineStatusMutation, vars, &out); err != nil {
		return nil, err
	}
	if !out.ChangeQuarantineStatus.Success {
		return nil, fmt.Errorf("ChangeQuarantineStatus reported failure for %s", target.ResourceID)
	}
	change := &QuarantineChange{
		Count:         int(out.ChangeQuarantineStatus.Count),
		TransactionID: out.ChangeQuarantineStatus.TransactionID,
	}
	for _, message := range out.ChangeQuarantineStatus.Messages {
		change.Messages = append(change.Messages, message.Message)
	}
	return change, nil
}

// WaitForQuarantineChange waits until the transaction applying change has
// completed, and returns what the platform said on completing it. A change the
// platform had nothing to apply for returns at once.
//
// Completed does not mean applied: the platform completes a transaction whose
// identity the cloud rejected, and says so only in this message.
func (c *Client) WaitForQuarantineChange(ctx context.Context, change *QuarantineChange, timeout time.Duration) (string, error) {
	if change == nil || change.TransactionID == "" {
		return "", nil
	}
	transaction, err := c.WaitForTransactionStatus(ctx, change.TransactionID, StatusCompleted, timeout)
	if err != nil {
		return "", err
	}
	return transaction.StatusMsg, nil
}

// QuarantineZombies quarantines every identity at or under scope that has gone
// unused for days. The platform applies it in a transaction of its own.
//
// Sent once and never retried: a repeat opens a second transaction.
func (c *Client) QuarantineZombies(ctx context.Context, scope string, days int64) (*QuarantineChange, error) {
	if scope == "" {
		return nil, fmt.Errorf("refusing to quarantine unused identities without a scope")
	}
	if days < 1 {
		return nil, fmt.Errorf("days unused must be at least 1, got %d", days)
	}
	var out struct {
		QuarantineZombiesAtScope struct {
			Success       bool   `json:"success"`
			Count         int64  `json:"count"`
			TransactionID string `json:"transactionId"`
		} `json:"QuarantineZombiesAtScope"`
	}
	vars := map[string]any{"input": map[string]any{
		"scope":              scope,
		"daysSinceLastLogin": days,
		"forceStaged":        false,
	}}
	if err := c.ExecuteOnce(ctx, quarantineZombiesAtScopeMutation, vars, &out); err != nil {
		return nil, err
	}
	if !out.QuarantineZombiesAtScope.Success {
		return nil, fmt.Errorf("QuarantineZombiesAtScope reported failure at %s", scope)
	}
	return &QuarantineChange{
		Count:         int(out.QuarantineZombiesAtScope.Count),
		TransactionID: out.QuarantineZombiesAtScope.TransactionID,
	}, nil
}

// ReleaseZombies releases every identity in quarantine at or under scope,
// whoever quarantined it.
//
// The platform matches scopes by plain prefix here, so this must only be
// called once QuarantinedOutside has come back empty for the same scope.
func (c *Client) ReleaseZombies(ctx context.Context, scope string) (*QuarantineChange, error) {
	if scope == "" {
		return nil, fmt.Errorf("refusing to release quarantined identities without a scope")
	}
	var out struct {
		ReanimateZombiesAtScope struct {
			Success       bool   `json:"success"`
			Count         int64  `json:"count"`
			TransactionID string `json:"transactionId"`
		} `json:"ReanimateZombiesAtScope"`
	}
	vars := map[string]any{"input": map[string]any{
		"scope": scope,
		// Required by the shared input type and ignored by a release.
		"daysSinceLastLogin": 1,
		"forceStaged":        false,
	}}
	if err := c.ExecuteOnce(ctx, reanimateZombiesAtScopeMutation, vars, &out); err != nil {
		return nil, err
	}
	if !out.ReanimateZombiesAtScope.Success {
		return nil, fmt.Errorf("ReanimateZombiesAtScope reported failure at %s", scope)
	}
	return &QuarantineChange{
		Count:         int(out.ReanimateZombiesAtScope.Count),
		TransactionID: out.ReanimateZombiesAtScope.TransactionID,
	}, nil
}

// QuarantinedOutside returns the identities the platform's release at scope
// would catch that are not at or under it: those of a sibling whose id begins
// with this scope's.
//
// The filter is the platform's own for that release, a case-insensitive
// pattern match on the scope followed by anything, so what comes back is what
// it would release. Asking with a stricter filter would miss what the pattern
// lets through.
func (c *Client) QuarantinedOutside(ctx context.Context, scope string) ([]QuarantinedIdentity, error) {
	where := map[string]any{"scope": map[string]any{"op": "ILIKE", "value": scope + "%"}}
	var matching []QuarantinedIdentity
	err := pageQuarantine(scope, func(limit, offset int) (int, error) {
		var out struct {
			IdentitiesInQuarantine struct {
				Items []QuarantinedIdentity `json:"items"`
			} `json:"IdentitiesInQuarantine"`
		}
		vars := map[string]any{"where": where, "limit": limit, "offset": offset}
		if err := c.Execute(ctx, identitiesInQuarantineQuery, vars, &out); err != nil {
			return 0, err
		}
		matching = append(matching, out.IdentitiesInQuarantine.Items...)
		return len(out.IdentitiesInQuarantine.Items), nil
	})
	if err != nil {
		return nil, err
	}
	var outside []QuarantinedIdentity
	for _, item := range matching {
		if !scopeWithin(item.Scope, scope) {
			outside = append(outside, item)
		}
	}
	return outside, nil
}

var (
	awsIAMIdentityPattern = regexp.MustCompile(`^arn:(aws|aws-us-gov|aws-cn):iam::(\d{12}):(user|role)/([\w+=,.@/-]+)$`)
	// IAM Identity Center owns these roles; the platform refuses to quarantine
	// them.
	ssoReservedRolePath = "role/aws-reserved/sso.amazonaws.com/"
)

// QuarantineIdentityAccount validates identity as something the platform can
// quarantine and returns the account it lives in.
//
// Only an exact IAM user or role ARN is accepted. Quarantine is matched on the
// identity's own id, so a pattern would be stored as an identity that does not
// exist.
func QuarantineIdentityAccount(identity string) (string, error) {
	if strings.ContainsAny(identity, "*?") {
		return "", fmt.Errorf("%q is a pattern; quarantine takes the full ARN of one IAM user or role", identity)
	}
	match := awsIAMIdentityPattern.FindStringSubmatch(identity)
	if match == nil {
		return "", fmt.Errorf("%q is not the ARN of an IAM user or role, such as "+
			"arn:aws:iam::123456789012:role/Example", identity)
	}
	if strings.Contains(identity, ":"+ssoReservedRolePath) {
		return "", fmt.Errorf("%q is an IAM Identity Center role, which cannot be quarantined", identity)
	}
	return match[2], nil
}

var gcpServiceAccountPattern = regexp.MustCompile(`^principal://iam\.googleapis\.com/projects/-/serviceAccounts/([a-z0-9][a-z0-9._-]*@[a-z0-9][a-z0-9.-]*)$`)

// Clouds an identity can be quarantined in one at a time.
const (
	QuarantineCloudAWS = "aws"
	QuarantineCloudGCP = "gcp"
)

// QuarantineIdentityInfo is what an identity's own id says about it.
type QuarantineIdentityInfo struct {
	Cloud string
	// Account is the AWS account the identity lives in. Empty for GCP, where
	// the id does not say which project that is.
	Account string
	Name    string
}

// ParseQuarantineIdentity validates identity as something the platform can
// quarantine: the ARN of an IAM user or role, or a GCP service account
// principal.
//
// A GCP user is refused although its principal is well formed: the platform
// accepts the request, reports success, and quarantines nothing, because its
// GCP quarantine handles service accounts only.
func ParseQuarantineIdentity(identity string) (QuarantineIdentityInfo, error) {
	if strings.ContainsAny(identity, "*?") {
		return QuarantineIdentityInfo{}, fmt.Errorf("%q is a pattern; quarantine takes the full id of one identity", identity)
	}
	if strings.HasPrefix(identity, "principal") {
		if match := gcpServiceAccountPattern.FindStringSubmatch(identity); match != nil {
			return QuarantineIdentityInfo{Cloud: QuarantineCloudGCP, Name: match[1]}, nil
		}
		return QuarantineIdentityInfo{}, fmt.Errorf("%q is not a GCP service account, such as "+
			"principal://iam.googleapis.com/projects/-/serviceAccounts/name@project.iam.gserviceaccount.com; "+
			"in GCP only service accounts can be quarantined", identity)
	}
	account, err := QuarantineIdentityAccount(identity)
	if err != nil {
		return QuarantineIdentityInfo{}, err
	}
	return QuarantineIdentityInfo{Cloud: QuarantineCloudAWS, Account: account}, nil
}
