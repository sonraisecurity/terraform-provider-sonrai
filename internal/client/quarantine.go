package client

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Actions a staged quarantine change carries.
const (
	QuarantineActionAdd    = "ADD"
	QuarantineActionRemove = "REMOVE"
)

const (
	// The platform puts every row a request matches in one message between its
	// own services, which is limited to a few megabytes, so nothing here may
	// ask for an unbounded number. That includes asking only for a count.
	quarantinePageSize = 2000
	// The page cap exists only so a misbehaving API cannot make the loop run
	// forever. Reaching it is an error: a truncated list would read as a
	// complete one. It allows a million entries, several times what the largest
	// organizations hold.
	quarantineMaxPages = 500
	// How much of a root is listed to answer for single identities under it.
	// Past this, asking for each by id is cheaper than listing the root.
	quarantineSharedPages = 3
)

const identitiesInQuarantineQuery = `
query identitiesInQuarantine($where: IdentitiesInQuarantineFilter, $limit: Long) {
  IdentitiesInQuarantine(where: $where) {
    items(orderBy: [{resourceId: {order: ASC}}], limit: $limit) {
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

const quarantinedScopesQuery = `
query quarantinedScopes($where: IdentitiesInQuarantineFilter, $limit: Long) {
  IdentitiesInQuarantine(where: $where) {
    items(orderBy: [{resourceId: {order: ASC}}], limit: $limit) {
      resourceId
      scope
    }
  }
}`

// How many identities one release carries. Each batch is one transaction, and
// the platform runs them one at a time for a root.
const quarantineReleaseBatch = 500

// errQuarantineListTooLong marks a listing that hit the page cap.
var errQuarantineListTooLong = errors.New("refusing to report a partial list")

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
	// tooLong is set in place of the lists when there were too many to read.
	// It is kept in the snapshot so that it is shared like one: every identity
	// under the root would otherwise page to the cap again to learn the same.
	tooLong error
}

// QuarantinedIdentities lists the identities in quarantine at scope and
// everything beneath it, sorted by id.
func (c *Client) QuarantinedIdentities(ctx context.Context, scope string) ([]QuarantinedIdentity, error) {
	snapshot, err := c.quarantineUnder(ctx, scope, quarantineMaxPages)
	if err != nil {
		return nil, err
	}
	return append([]QuarantinedIdentity(nil), snapshot.quarantined...), nil
}

// StagedQuarantines lists the undeployed quarantine changes at scope and
// everything beneath it, whoever staged them.
func (c *Client) StagedQuarantines(ctx context.Context, scope string) ([]StagedQuarantine, error) {
	snapshot, err := c.quarantineUnder(ctx, scope, quarantineMaxPages)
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
// is asked for by id. It is asked for by id as well when the root holds more
// than a few pages: an organization can have hundreds of thousands of
// identities in quarantine and a configuration name a handful of them.
func (c *Client) QuarantineState(ctx context.Context, rootScope, resourceID string) (*QuarantineState, error) {
	var snapshot quarantineSnapshot
	var err error
	byID := !c.cache.enabled()
	if !byID {
		snapshot, err = c.quarantineUnder(ctx, rootScope, quarantineSharedPages)
		byID = errors.Is(err, errQuarantineListTooLong)
	}
	if byID {
		snapshot, err = c.fetchQuarantine(ctx, rootScope, resourceID, quarantineMaxPages)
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

func (c *Client) quarantineUnder(ctx context.Context, scope string, maxPages int) (quarantineSnapshot, error) {
	key := cacheKey("quarantine", scope, strconv.Itoa(maxPages))
	cached, err := c.cache.get(ctx, key, func(ctx context.Context) (any, error) {
		snapshot, err := c.fetchQuarantine(ctx, scope, "", maxPages)
		if errors.Is(err, errQuarantineListTooLong) {
			return quarantineSnapshot{tooLong: err}, nil
		}
		return snapshot, err
	})
	if err != nil {
		return quarantineSnapshot{}, err
	}
	snapshot := cached.(quarantineSnapshot)
	if snapshot.tooLong != nil {
		return quarantineSnapshot{}, snapshot.tooLong
	}
	return snapshot, nil
}

// fetchQuarantine reads the quarantined and staged identities at or under
// scope, narrowed to one identity when resourceID is given.
func (c *Client) fetchQuarantine(ctx context.Context, scope, resourceID string, maxPages int) (quarantineSnapshot, error) {
	var snapshot quarantineSnapshot

	quarantined, err := c.quarantinedWithin(ctx, identitiesInQuarantineQuery, scope, resourceID, maxPages)
	if err != nil {
		return quarantineSnapshot{}, err
	}
	snapshot.quarantined = quarantined

	for page := 0; ; page++ {
		if page == maxPages {
			return quarantineSnapshot{}, quarantineTooLong(scope, maxPages)
		}
		var out struct {
			IdentitiesStagedForQuarantine struct {
				Items []StagedQuarantine `json:"items"`
			} `json:"IdentitiesStagedForQuarantine"`
		}
		vars := map[string]any{
			"where": quarantineFilter(scope, resourceID),
			"limit": quarantinePageSize, "offset": page * quarantinePageSize,
		}
		if err := c.Execute(ctx, identitiesStagedForQuarantineQuery, vars, &out); err != nil {
			return quarantineSnapshot{}, err
		}
		items := out.IdentitiesStagedForQuarantine.Items
		for _, item := range items {
			if scopeWithin(item.Scope, scope) {
				item.Action = normalizeStatus(item.Action)
				snapshot.staged = append(snapshot.staged, item)
			}
		}
		if len(items) < quarantinePageSize {
			break
		}
	}

	sort.SliceStable(snapshot.quarantined, func(i, j int) bool {
		return snapshot.quarantined[i].ResourceID < snapshot.quarantined[j].ResourceID
	})
	return snapshot, nil
}

// quarantinedWithin returns the quarantined identities at or under scope,
// narrowed to one when resourceID is given, with the fields query selects.
//
// Each page starts after the last id of the one before, which the platform
// keeps unique. Paging by offset would skip an identity whenever another left
// quarantine between two pages, and the skipped one would look released.
func (c *Client) quarantinedWithin(ctx context.Context, query, scope, resourceID string, maxPages int) ([]QuarantinedIdentity, error) {
	var within []QuarantinedIdentity
	where := quarantineFilter(scope, resourceID)
	last := ""
	for range maxPages {
		var out struct {
			IdentitiesInQuarantine struct {
				Items []QuarantinedIdentity `json:"items"`
			} `json:"IdentitiesInQuarantine"`
		}
		vars := map[string]any{"where": where, "limit": quarantinePageSize}
		if err := c.Execute(ctx, query, vars, &out); err != nil {
			return nil, err
		}
		items := out.IdentitiesInQuarantine.Items
		for _, item := range items {
			// The filter is a plain prefix match, so "aws/r-abcd" also returns
			// the rows of a sibling "aws/r-abcd2".
			if scopeWithin(item.Scope, scope) {
				within = append(within, item)
			}
		}
		if resourceID != "" || len(items) < quarantinePageSize {
			return within, nil
		}
		next := items[len(items)-1].ResourceID
		if next == last {
			return nil, fmt.Errorf("listing quarantine under %q stopped advancing at %s", scope, next)
		}
		last = next
		where["resourceId"] = map[string]any{"op": "GT", "value": last}
	}
	return nil, quarantineTooLong(scope, maxPages)
}

func quarantineFilter(scope, resourceID string) map[string]any {
	where := map[string]any{"scope": map[string]any{"op": "STARTS_WITH", "value": scope}}
	if resourceID != "" {
		where["resourceId"] = map[string]any{"op": "EQ", "value": resourceID}
	}
	return where
}

func quarantineTooLong(scope string, maxPages int) error {
	return fmt.Errorf("more than %d quarantine entries under %q: %w",
		quarantinePageSize*maxPages, scope, errQuarantineListTooLong)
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
	return c.changeQuarantineStatus(ctx, rootScope, QuarantineActionAdd, []QuarantineTarget{target})
}

// ReleaseIdentity releases target from quarantine, with the same caveats as
// QuarantineIdentity.
//
// A release is applied directly and never staged: a control submission claims
// a staged release and completes without applying it.
func (c *Client) ReleaseIdentity(ctx context.Context, rootScope string, target QuarantineTarget) (*QuarantineChange, error) {
	return c.changeQuarantineStatus(ctx, rootScope, QuarantineActionRemove, []QuarantineTarget{target})
}

func (c *Client) changeQuarantineStatus(ctx context.Context, rootScope, action string, targets []QuarantineTarget) (*QuarantineChange, error) {
	// A release with no identities is how the platform is told to release
	// everything under the root.
	if len(targets) == 0 {
		return nil, fmt.Errorf("refusing to change quarantine without an identity")
	}
	if rootScope == "" {
		return nil, fmt.Errorf("refusing to change quarantine without a root scope")
	}
	identities := make([]map[string]any, 0, len(targets))
	for _, target := range targets {
		if target.ResourceID == "" || target.Scope == "" {
			return nil, fmt.Errorf("refusing to change quarantine without an identity and its scope")
		}
		if !scopeWithin(target.Scope, rootScope) {
			return nil, fmt.Errorf("refusing to change quarantine for %s: its scope %q is not under %q",
				target.ResourceID, target.Scope, rootScope)
		}
		identities = append(identities, map[string]any{
			"resourceId": target.ResourceID,
			"account":    target.Account,
			"scope":      target.Scope,
			"name":       target.Name,
		})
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
		"identities":  identities,
		"action":      action,
		"rootScope":   rootScope,
		"forceStaged": false,
	}}
	if err := c.ExecuteOnce(ctx, changeQuarantineStatusMutation, vars, &out); err != nil {
		return nil, err
	}
	if !out.ChangeQuarantineStatus.Success {
		return nil, fmt.Errorf("ChangeQuarantineStatus reported failure for %s", targets[0].ResourceID)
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

// QuarantinedCount returns how many identities are in quarantine at scope and
// beneath it. It is never answered from a shared read.
//
// The platform's own count is the number of rows it returned, so it cannot be
// asked for without asking for the rows.
func (c *Client) QuarantinedCount(ctx context.Context, scope string) (int, error) {
	if scope == "" {
		return 0, fmt.Errorf("refusing to count quarantined identities without a scope")
	}
	within, err := c.quarantinedWithin(ctx, quarantinedScopesQuery, scope, "", quarantineMaxPages)
	return len(within), err
}

// QuarantineRelease is the result of releasing everything under a scope.
type QuarantineRelease struct {
	// Found is how many identities were in quarantine under the scope.
	Found int
	// Remaining are those that were asked to be released and are still in
	// quarantine once the platform reported each release done.
	Remaining []QuarantinedIdentity
	// TransactionIDs are the transactions that applied the release.
	TransactionIDs []string
}

// ReleaseQuarantinedUnder releases every identity in quarantine at scope and
// beneath it, whoever quarantined it, waits for each release to be applied,
// and reads the scope back.
//
// It names each identity it releases. The platform's own release-at-scope
// picks by matching the start of the scope path, which also takes a sibling
// whose id begins with this scope's; listing first and naming exactly what was
// found under the scope cannot.
//
// A failure part of the way leaves the earlier batches released.
func (c *Client) ReleaseQuarantinedUnder(ctx context.Context, rootScope, scope string, timeout time.Duration) (*QuarantineRelease, error) {
	if scope == "" || rootScope == "" {
		return nil, fmt.Errorf("refusing to release quarantined identities without a scope and its root")
	}
	if !scopeWithin(scope, rootScope) {
		return nil, fmt.Errorf("refusing to release under %q, which is not under %q", scope, rootScope)
	}
	quarantined, err := c.quarantinedWithin(ctx, identitiesInQuarantineQuery, scope, "", quarantineMaxPages)
	if err != nil {
		return nil, err
	}
	release := &QuarantineRelease{Found: len(quarantined)}
	asked := make(map[string]struct{}, len(quarantined))
	for start := 0; start < len(quarantined); start += quarantineReleaseBatch {
		end := min(start+quarantineReleaseBatch, len(quarantined))
		targets := make([]QuarantineTarget, 0, end-start)
		for _, identity := range quarantined[start:end] {
			targets = append(targets, QuarantineTarget{
				ResourceID: identity.ResourceID,
				Account:    identity.Account,
				Scope:      identity.Scope,
				Name:       identity.Name,
			})
			asked[identity.ResourceID] = struct{}{}
		}
		change, err := c.changeQuarantineStatus(ctx, rootScope, QuarantineActionRemove, targets)
		if err != nil {
			return release, err
		}
		if change.TransactionID != "" {
			release.TransactionIDs = append(release.TransactionIDs, change.TransactionID)
		}
		if _, err := c.WaitForQuarantineChange(ctx, change, timeout); err != nil {
			return release, err
		}
	}
	if release.Found == 0 {
		return release, nil
	}

	after, err := c.quarantinedWithin(ctx, quarantinedScopesQuery, scope, "", quarantineMaxPages)
	if err != nil {
		return release, err
	}
	for _, identity := range after {
		if _, ok := asked[identity.ResourceID]; ok {
			release.Remaining = append(release.Remaining, identity)
		}
	}
	return release, nil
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
