package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

type gqlCall struct {
	Query     string
	Variables map[string]any
}

// gqlClient answers each request with whatever respond returns for it, and
// records what was sent.
func gqlClient(t *testing.T, calls *[]gqlCall, respond func(call gqlCall) string) *Client {
	t.Helper()
	return newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var call gqlCall
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Errorf("request body is not JSON: %v", err)
		}
		call.Query, call.Variables = req.Query, req.Variables
		if calls != nil {
			*calls = append(*calls, call)
		}
		_, _ = w.Write([]byte(respond(call)))
	})
}

func operation(call gqlCall) string {
	for _, name := range []string{
		"IdentitiesInQuarantine", "IdentitiesStagedForQuarantine", "ChangeQuarantineStatus",
		"QuarantineZombiesAtScope", "ReanimateZombiesAtScope",
		"EffectiveScopedCPFConfigs", "UpdateScopedCPFConfigs", "ResetScopedCPFConfig", "ScopedCPFConfigs",
		"UpdateCPFConfigs", "ResetCPFConfig", "CPFConfigs",
	} {
		if strings.Contains(call.Query, name+"(") || strings.Contains(call.Query, name+" {") {
			return name
		}
	}
	return ""
}

const quarantinedResponse = `{"data":{"IdentitiesInQuarantine":{"items":[
  {"resourceId":"arn:aws:iam::222222222222:role/Zed","name":"Zed","account":"222222222222",
   "scope":"aws/r-abcd/ou-1/222222222222","quarantinedBy":"srn:user/1","quarantinedByFriendlyName":"Someone",
   "quarantinedOn":1796945948788,"inTransaction":false},
  {"resourceId":"arn:aws:iam::111111111111:role/Alpha","name":"Alpha","account":"111111111111",
   "scope":"aws/r-abcd/111111111111","quarantinedBy":"srn:user/1","quarantinedOn":1796945948788},
  {"resourceId":"arn:aws:iam::333333333333:role/Sibling","name":"Sibling","account":"333333333333",
   "scope":"aws/r-abcd2/333333333333","quarantinedOn":1}
]}}}`

const stagedResponse = `{"data":{"IdentitiesStagedForQuarantine":{"items":[
  {"resourceId":"arn:aws:iam::111111111111:role/Alpha","name":"Alpha","account":"111111111111",
   "scope":"aws/r-abcd/111111111111","stagedBy":"srn:user/2","action":"remove","inTransaction":false},
  {"resourceId":"arn:aws:iam::111111111111:role/New","name":"New","account":"111111111111",
   "scope":"aws/r-abcd/111111111111","stagedBy":"srn:user/2","action":"ADD","inTransaction":true,"transactionId":"tx-1"},
  {"resourceId":"arn:aws:iam::333333333333:role/Other","scope":"aws/r-abcd2/333333333333","action":"ADD"}
]}}}`

func quarantineResponder(call gqlCall) string {
	switch operation(call) {
	case "IdentitiesInQuarantine":
		return quarantinedResponse
	case "IdentitiesStagedForQuarantine":
		return stagedResponse
	}
	return `{"errors":[{"message":"unexpected operation"}]}`
}

func TestQuarantinedIdentitiesDropsSiblingRootsAndSorts(t *testing.T) {
	var calls []gqlCall
	c := gqlClient(t, &calls, quarantineResponder)

	identities, err := c.QuarantinedIdentities(context.Background(), "aws/r-abcd")
	if err != nil {
		t.Fatalf("QuarantinedIdentities: %v", err)
	}
	if len(identities) != 2 {
		t.Fatalf("got %d identities, want 2 with the sibling root's dropped", len(identities))
	}
	if identities[0].Name != "Alpha" || identities[1].Name != "Zed" {
		t.Errorf("not sorted by id: %q, %q", identities[0].Name, identities[1].Name)
	}

	staged, err := c.StagedQuarantines(context.Background(), "aws/r-abcd")
	if err != nil {
		t.Fatalf("StagedQuarantines: %v", err)
	}
	if len(staged) != 2 {
		t.Fatalf("got %d staged, want 2", len(staged))
	}
	if staged[0].Action != QuarantineActionRemove {
		t.Errorf("action not normalized: %q", staged[0].Action)
	}
	if len(calls) != 2 {
		t.Errorf("made %d requests, want the two listings shared between both calls", len(calls))
	}
	where := calls[0].Variables["where"].(map[string]any)["scope"].(map[string]any)
	if where["op"] != "STARTS_WITH" || where["value"] != "aws/r-abcd" {
		t.Errorf("unexpected scope filter: %v", where)
	}
}

func TestQuarantineStateCombinesQuarantinedAndStaged(t *testing.T) {
	c := gqlClient(t, nil, quarantineResponder)
	ctx := context.Background()

	alpha, err := c.QuarantineState(ctx, "aws/r-abcd", "arn:aws:iam::111111111111:role/Alpha")
	if err != nil {
		t.Fatalf("QuarantineState: %v", err)
	}
	if alpha.Quarantined == nil || !alpha.StagedFor(QuarantineActionRemove) || alpha.StagedFor(QuarantineActionAdd) {
		t.Errorf("Alpha should be quarantined with a release staged: %+v", alpha)
	}
	if alpha.Deploying() {
		t.Error("Alpha's release is not in a transaction")
	}

	fresh, err := c.QuarantineState(ctx, "aws/r-abcd", "arn:aws:iam::111111111111:role/New")
	if err != nil {
		t.Fatalf("QuarantineState: %v", err)
	}
	if fresh.Quarantined != nil || !fresh.StagedFor(QuarantineActionAdd) || !fresh.Deploying() {
		t.Errorf("New should be staged and deploying: %+v", fresh)
	}

	absent, err := c.QuarantineState(ctx, "aws/r-abcd", "arn:aws:iam::111111111111:role/Nobody")
	if err != nil {
		t.Fatalf("QuarantineState: %v", err)
	}
	if absent.Quarantined != nil || len(absent.Staged) != 0 {
		t.Errorf("Nobody should have nothing: %+v", absent)
	}
}

func TestQuarantineStateAsksByIDAfterAWrite(t *testing.T) {
	var calls []gqlCall
	c := gqlClient(t, &calls, quarantineResponder)
	c.cache.disable()

	if _, err := c.QuarantineState(context.Background(), "aws/r-abcd", "arn:aws:iam::111111111111:role/Alpha"); err != nil {
		t.Fatalf("QuarantineState: %v", err)
	}
	for _, call := range calls {
		where := call.Variables["where"].(map[string]any)
		byID, ok := where["resourceId"].(map[string]any)
		if !ok || byID["op"] != "EQ" || byID["value"] != "arn:aws:iam::111111111111:role/Alpha" {
			t.Errorf("%s was not narrowed to the identity: %v", operation(call), where)
		}
	}
}

func TestQuarantineListingRefusesToTruncate(t *testing.T) {
	requests := 0
	c := gqlClient(t, nil, func(gqlCall) string { requests++; return fullQuarantinePage(requests) })
	c.limiter.SetLimit(rate.Inf)

	_, err := c.quarantinedWithin(context.Background(), identitiesInQuarantineQuery, "aws/r-abcd", "", 4)
	if !errors.Is(err, errQuarantineListTooLong) || !strings.Contains(err.Error(), "partial list") {
		t.Fatalf("want a refusal to report a partial list, got %v", err)
	}
	if requests != 4 {
		t.Errorf("made %d requests, want 4", requests)
	}
}

func TestQuarantineListingStopsWhenItDoesNotAdvance(t *testing.T) {
	requests := 0
	c := gqlClient(t, nil, func(gqlCall) string { requests++; return fullQuarantinePage(1) })
	if _, err := c.QuarantinedIdentities(context.Background(), "aws/r-abcd"); err == nil {
		t.Fatal("a platform repeating the same page must be an error, not a list with duplicates")
	}
	if requests != 2 {
		t.Errorf("made %d requests, want it to stop at the first repeat", requests)
	}
}

func fullQuarantinePage(page int) string {
	items := make([]string, quarantinePageSize)
	for i := range items {
		items[i] = fmt.Sprintf(`{"resourceId":"arn:aws:iam::111111111111:role/R%04d-%05d","scope":"aws/r-abcd/111111111111"}`, page, i)
	}
	return `{"data":{"IdentitiesInQuarantine":{"items":[` + strings.Join(items, ",") + `]}}}`
}

func TestQuarantineIdentitySendsOneIdentityDirectly(t *testing.T) {
	var calls []gqlCall
	c := gqlClient(t, &calls, func(gqlCall) string {
		return `{"data":{"ChangeQuarantineStatus":{"success":true,"count":0,"transactionId":"",
			"scopedAuditMessages":[{"scope":"aws/r-abcd/111111111111","message":"skipped: tag exemption"}]}}}`
	})
	target := QuarantineTarget{
		ResourceID: "arn:aws:iam::111111111111:role/Alpha", Account: "111111111111", Scope: "aws/r-abcd/111111111111",
	}

	change, err := c.QuarantineIdentity(context.Background(), "aws/r-abcd", target)
	if err != nil {
		t.Fatalf("QuarantineIdentity: %v", err)
	}
	if change.Count != 0 || change.TransactionID != "" || len(change.Messages) != 1 ||
		change.Messages[0] != "skipped: tag exemption" {
		t.Errorf("unexpected change: %+v", change)
	}
	if len(calls) != 1 {
		t.Fatalf("made %d requests, want 1", len(calls))
	}
	input := calls[0].Variables["input"].(map[string]any)
	if input["forceStaged"] != false {
		t.Error("forceStaged must be false: a control submission drops a staged release")
	}
	if input["action"] != "ADD" || input["rootScope"] != "aws/r-abcd" {
		t.Errorf("unexpected input: %v", input)
	}
	identities := input["identities"].([]any)
	if len(identities) != 1 {
		t.Fatalf("sent %d identities, want 1", len(identities))
	}
	sent := identities[0].(map[string]any)
	if sent["resourceId"] != target.ResourceID || sent["scope"] != target.Scope || sent["account"] != target.Account {
		t.Errorf("unexpected identity: %v", sent)
	}

	// Nothing to apply, so nothing to wait for.
	if _, err := c.WaitForQuarantineChange(context.Background(), change, time.Second); err != nil {
		t.Errorf("WaitForQuarantineChange with no transaction: %v", err)
	}
	if len(calls) != 1 {
		t.Errorf("waiting on no transaction made %d more requests", len(calls)-1)
	}
}

func TestReleaseIdentityReturnsItsTransaction(t *testing.T) {
	var calls []gqlCall
	c := gqlClient(t, &calls, func(gqlCall) string {
		return `{"data":{"ChangeQuarantineStatus":{"success":true,"count":1,"transactionId":"tx-1"}}}`
	})
	target := QuarantineTarget{ResourceID: "arn:aws:iam::111111111111:role/Alpha", Scope: "aws/r-abcd/111111111111"}
	change, err := c.ReleaseIdentity(context.Background(), "aws/r-abcd", target)
	if err != nil || change.Count != 1 || change.TransactionID != "tx-1" {
		t.Fatalf("ReleaseIdentity = %+v, %v", change, err)
	}
	input := calls[0].Variables["input"].(map[string]any)
	if input["action"] != "REMOVE" || input["forceStaged"] != false || len(input["identities"].([]any)) != 1 {
		t.Errorf("unexpected input: %v", input)
	}
}

func TestQuarantineChangesAreNotRetried(t *testing.T) {
	attempts := 0
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		http.Error(w, "bad gateway", http.StatusBadGateway)
	})
	target := QuarantineTarget{ResourceID: "arn:aws:iam::111111111111:role/Alpha", Scope: "aws/r-abcd/111111111111"}
	if _, err := c.ReleaseIdentity(context.Background(), "aws/r-abcd", target); err == nil {
		t.Fatal("expected an error")
	}
	if attempts != 1 {
		t.Errorf("made %d attempts; a repeat would open a second transaction", attempts)
	}
}

func TestQuarantineChangeNeverSendsAnEmptyTarget(t *testing.T) {
	requests := 0
	c := gqlClient(t, nil, func(gqlCall) string { requests++; return `{"data":{}}` })
	ctx := context.Background()

	cases := map[string]func() error{
		"release without an identity": func() error {
			_, err := c.ReleaseIdentity(ctx, "aws/r-abcd", QuarantineTarget{Scope: "aws/r-abcd/111111111111"})
			return err
		},
		"release without a scope": func() error {
			_, err := c.ReleaseIdentity(ctx, "aws/r-abcd", QuarantineTarget{ResourceID: "arn:aws:iam::111111111111:role/A"})
			return err
		},
		"quarantine without a root": func() error {
			_, err := c.QuarantineIdentity(ctx, "", QuarantineTarget{ResourceID: "arn:aws:iam::111111111111:role/A", Scope: "s"})
			return err
		},
		"quarantine all without a scope": func() error {
			_, err := c.QuarantineZombies(ctx, "", 90)
			return err
		},
		"quarantine all without days": func() error {
			_, err := c.QuarantineZombies(ctx, "aws/r-abcd", 0)
			return err
		},
		"release under a scope without the scope": func() error {
			_, err := c.ReleaseQuarantinedUnder(ctx, "aws/r-abcd", "", time.Second)
			return err
		},
		"release under a scope outside its root": func() error {
			_, err := c.ReleaseQuarantinedUnder(ctx, "aws/r-abcd", "aws/r-abcd2/333333333333", time.Second)
			return err
		},
		"change for a scope outside the root": func() error {
			_, err := c.ReleaseIdentity(ctx, "aws/r-abcd", QuarantineTarget{
				ResourceID: "arn:aws:iam::333333333333:role/A", Scope: "aws/r-abcd2/333333333333"})
			return err
		},
		"count without a scope": func() error {
			_, err := c.QuarantinedCount(ctx, "")
			return err
		},
	}
	for name, run := range cases {
		if err := run(); err == nil {
			t.Errorf("%s: expected a refusal", name)
		}
	}
	if requests != 0 {
		t.Errorf("%d requests reached the platform; a refused call must send nothing", requests)
	}
}

func TestQuarantineZombiesIsDirectAndCounted(t *testing.T) {
	var calls []gqlCall
	c := gqlClient(t, &calls, func(call gqlCall) string {
		return fmt.Sprintf(`{"data":{"%s":{"success":true,"count":7,"transactionId":"tx-9"}}}`, operation(call))
	})
	ctx := context.Background()

	change, err := c.QuarantineZombies(ctx, "aws/r-abcd/ou-1", 90)
	if err != nil || change.Count != 7 || change.TransactionID != "tx-9" {
		t.Fatalf("QuarantineZombies = %+v, %v", change, err)
	}
	input := calls[0].Variables["input"].(map[string]any)
	if input["forceStaged"] != false || input["scope"] != "aws/r-abcd/ou-1" || input["daysSinceLastLogin"] != float64(90) {
		t.Errorf("unexpected input: %v", input)
	}
	if _, sent := input["identityTypes"]; sent {
		t.Error("identityTypes should be left to the platform's default")
	}
}

func TestWaitForQuarantineChangeFollowsItsTransaction(t *testing.T) {
	polls := 0
	c := gqlClient(t, nil, func(gqlCall) string {
		polls++
		status := "QUEUED"
		if polls >= 3 {
			status = "COMPLETED"
		}
		return `{"data":{"ControlTransactions":{"items":[{"transactionId":"tx-1","status":"` + status +
			`","statusMsg":"invalid principal: x"}]}}}`
	})
	message, err := c.WaitForQuarantineChange(context.Background(), &QuarantineChange{TransactionID: "tx-1"}, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitForQuarantineChange: %v", err)
	}
	if message != "invalid principal: x" {
		t.Errorf("the transaction's own message was lost: %q", message)
	}
	if polls != 3 {
		t.Errorf("polled %d times, want 3", polls)
	}

	failed := gqlClient(t, nil, func(gqlCall) string {
		return `{"data":{"ControlTransactions":{"items":[{"transactionId":"tx-2","status":"FAILED","statusMsg":"no"}]}}}`
	})
	if _, err := failed.WaitForQuarantineChange(context.Background(), &QuarantineChange{TransactionID: "tx-2"}, 5*time.Second); err == nil {
		t.Error("a failed transaction should be an error")
	}
}

func TestParseQuarantineIdentity(t *testing.T) {
	valid := map[string]QuarantineIdentityInfo{
		"arn:aws:iam::123456789012:role/Example": {Cloud: "aws", Account: "123456789012"},
		"principal://iam.googleapis.com/projects/-/serviceAccounts/svc@my-project.iam.gserviceaccount.com": {
			Cloud: "gcp", Name: "svc@my-project.iam.gserviceaccount.com"},
		"principal://iam.googleapis.com/projects/-/serviceAccounts/123-compute@developer.gserviceaccount.com": {
			Cloud: "gcp", Name: "123-compute@developer.gserviceaccount.com"},
	}
	for identity, want := range valid {
		got, err := ParseQuarantineIdentity(identity)
		if err != nil || got != want {
			t.Errorf("ParseQuarantineIdentity(%q) = %+v, %v", identity, got, err)
		}
	}
	invalid := []string{
		"",
		"someone@example.com",
		"serviceAccount:svc@my-project.iam.gserviceaccount.com",
		"principalSet://goog/group/team@example.com",
		"principal://goog/subject/*@example.com",
		"principal://goog/subject/someone@example.com",
		"principal://iam.googleapis.com/projects/my-project/serviceAccounts/svc@my-project.iam.gserviceaccount.com",
		"principal://iam.googleapis.com/projects/-/serviceAccounts/svc@my-project.iam.gserviceaccount.com/extra",
		"principal://goog/subject/someone@example.com\nx",
		"arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_x",
	}
	for _, identity := range invalid {
		if _, err := ParseQuarantineIdentity(identity); err == nil {
			t.Errorf("ParseQuarantineIdentity(%q) should be refused", identity)
		}
	}
}

func TestQuarantineIdentityAccount(t *testing.T) {
	valid := map[string]string{
		"arn:aws:iam::123456789012:role/Example":              "123456789012",
		"arn:aws:iam::123456789012:user/path/to/someone":      "123456789012",
		"arn:aws:iam::123456789012:role/name@with+odd=chars,": "123456789012",
		"arn:aws-us-gov:iam::123456789012:role/Example":       "123456789012",
	}
	for arn, want := range valid {
		got, err := QuarantineIdentityAccount(arn)
		if err != nil || got != want {
			t.Errorf("QuarantineIdentityAccount(%q) = %q, %v; want %q", arn, got, err, want)
		}
	}

	invalid := []string{
		"",
		"*e/BreakGlass",
		"arn:aws:iam::123456789012:role/*",
		"arn:aws:iam::123456789012:role/Exam?le",
		"arn:aws:iam::123456789012:group/Admins",
		"arn:aws:iam::12345:role/Example",
		"arn:aws:sts::123456789012:assumed-role/Example/session",
		"arn:aws:iam::123456789012:root",
		"arn:aws:iam::123456789012:role/",
		"arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef",
		"arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_Admin_0123456789abcdef",
		"arn:aws:iam::123456789012:role/Example\nextra",
	}
	for _, arn := range invalid {
		if _, err := QuarantineIdentityAccount(arn); err == nil {
			t.Errorf("QuarantineIdentityAccount(%q) should be rejected", arn)
		}
	}
}

func TestWaitForQuarantineChangeTimesOut(t *testing.T) {
	c := gqlClient(t, nil, func(gqlCall) string {
		return `{"data":{"ControlTransactions":{"items":[{"transactionId":"tx-3","status":"QUEUED"}]}}}`
	})
	_, err := c.WaitForQuarantineChange(context.Background(), &QuarantineChange{TransactionID: "tx-3"}, 50*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("a transaction that stays queued should time out, got %v", err)
	}
}

func TestQuarantineStateAsksByIDWhenTheRootIsLarge(t *testing.T) {
	server := largeQuarantine(quarantinePageSize*quarantineSharedPages + 1)
	listings, byID := 0, 0
	c := gqlClient(t, nil, func(call gqlCall) string {
		filter, _ := call.Variables["where"].(map[string]any)["resourceId"].(map[string]any)
		if filter["op"] == "EQ" {
			byID++
		} else {
			listings++
		}
		return server.respond(call)
	})
	for range 3 {
		state, err := c.QuarantineState(context.Background(), "aws/r-abcd", server.rows[5].ResourceID)
		if err != nil {
			t.Fatalf("a large root should be answered by id, got %v", err)
		}
		if state.Quarantined == nil {
			t.Fatal("the identity is quarantined and was reported as not")
		}
	}
	if listings != quarantineSharedPages {
		t.Errorf("listed %d pages; the root should be found too large once and not paged again", listings)
	}
	if byID != 6 {
		t.Errorf("made %d by-id requests, want two for each of three reads", byID)
	}
}

func TestQuarantineAtTheScaleOfALargeOrganization(t *testing.T) {
	const total = 250_000
	server := largeQuarantine(total)
	c := gqlClient(t, nil, server.respond)
	c.limiter.SetLimit(rate.Inf)
	ctx := context.Background()

	count, err := c.QuarantinedCount(ctx, "aws/r-abcd")
	if err != nil || count != total {
		t.Fatalf("QuarantinedCount = %d, %v", count, err)
	}
	identities, err := c.QuarantinedIdentities(ctx, "aws/r-abcd")
	if err != nil || len(identities) != total {
		t.Fatalf("QuarantinedIdentities returned %d, %v", len(identities), err)
	}
	for i := 1; i < len(identities); i++ {
		if identities[i-1].ResourceID >= identities[i].ResourceID {
			t.Fatalf("identity %d is repeated or out of order: %s", i, identities[i].ResourceID)
		}
	}
	if server.largest > quarantinePageSize {
		t.Errorf("one request returned %d rows; the platform cannot carry an unbounded number", server.largest)
	}
}

func TestQuarantineListingSkipsNothingWhenIdentitiesLeaveMeanwhile(t *testing.T) {
	server := largeQuarantine(quarantinePageSize * 2)
	final := server.rows[len(server.rows)-1].ResourceID
	first := true
	c := gqlClient(t, nil, func(call gqlCall) string {
		answer := server.respond(call)
		if first {
			first = false
			server.rows = server.rows[10:]
		}
		return answer
	})
	identities, err := c.quarantinedWithin(context.Background(), identitiesInQuarantineQuery, "aws/r-abcd", "", quarantineMaxPages)
	if err != nil {
		t.Fatalf("quarantinedWithin: %v", err)
	}
	if len(identities) != quarantinePageSize*2 || identities[len(identities)-1].ResourceID != final {
		t.Errorf("got %d identities, want none of those after the first page skipped", len(identities))
	}
}

func TestQuarantinedCountLeavesOutPrefixSiblings(t *testing.T) {
	c := gqlClient(t, nil, quarantineResponder)
	if count, err := c.QuarantinedCount(context.Background(), "aws/r-abcd"); err != nil || count != 2 {
		t.Fatalf("QuarantinedCount = %d, %v; want the sibling root's identity left out", count, err)
	}
}

// releaseServer plays a platform holding quarantined rows in id order, which a
// REMOVE takes out unless they are named in stuck.
type releaseServer struct {
	rows    []QuarantinedIdentity
	stuck   map[string]bool
	removes [][]any
	// largest is the most rows any one request has returned.
	largest int
}

func largeQuarantine(total int) *releaseServer {
	server := &releaseServer{}
	for i := range total {
		server.rows = append(server.rows, QuarantinedIdentity{
			ResourceID: fmt.Sprintf("arn:aws:iam::111111111111:role/R%07d", i), Scope: "aws/r-abcd/111111111111"})
	}
	return server
}

func (rs *releaseServer) respond(call gqlCall) string {
	switch operation(call) {
	case "IdentitiesInQuarantine":
		limit := len(rs.rows)
		if given, ok := call.Variables["limit"].(float64); ok {
			limit = int(given)
		}
		filter, _ := call.Variables["where"].(map[string]any)["resourceId"].(map[string]any)
		value, _ := filter["value"].(string)
		start := sort.Search(len(rs.rows), func(i int) bool {
			if filter["op"] == "GT" {
				return rs.rows[i].ResourceID > value
			}
			return rs.rows[i].ResourceID >= value
		})
		page := rs.rows[start:min(start+limit, len(rs.rows))]
		if filter["op"] == "EQ" {
			page = page[:min(1, len(page))]
		}
		rs.largest = max(rs.largest, len(page))
		raw, _ := json.Marshal(page)
		return `{"data":{"IdentitiesInQuarantine":{"items":` + string(raw) + `}}}`
	case "IdentitiesStagedForQuarantine":
		return `{"data":{"IdentitiesStagedForQuarantine":{"items":[]}}}`
	case "ChangeQuarantineStatus":
		identities := call.Variables["input"].(map[string]any)["identities"].([]any)
		rs.removes = append(rs.removes, identities)
		gone := map[string]bool{}
		for _, identity := range identities {
			id := identity.(map[string]any)["resourceId"].(string)
			gone[id] = !rs.stuck[id]
		}
		var kept []QuarantinedIdentity
		for _, row := range rs.rows {
			if !gone[row.ResourceID] {
				kept = append(kept, row)
			}
		}
		rs.rows = kept
		return fmt.Sprintf(`{"data":{"ChangeQuarantineStatus":{"success":true,"count":%d,"transactionId":"tx-%d"}}}`,
			len(identities), len(rs.removes))
	}
	return `{"data":{"ControlTransactions":{"items":[{"transactionId":"tx","status":"COMPLETED"}]}}}`
}

func TestReleaseQuarantinedUnderNamesOnlyWhatIsUnderTheScope(t *testing.T) {
	server := &releaseServer{rows: []QuarantinedIdentity{
		{ResourceID: "arn:aws:iam::111111111111:role/A", Name: "A", Account: "111111111111", Scope: "aws/r-abcd/ou-1"},
		{ResourceID: "arn:aws:iam::222222222222:role/B", Name: "B", Account: "222222222222", Scope: "aws/r-abcd/ou-1/222222222222"},
		{ResourceID: "arn:aws:iam::333333333333:role/Sibling", Name: "S", Account: "333333333333", Scope: "aws/r-abcd/ou-12/333333333333"},
	}}
	c := gqlClient(t, nil, server.respond)

	release, err := c.ReleaseQuarantinedUnder(context.Background(), "aws/r-abcd", "aws/r-abcd/ou-1", time.Second)
	if err != nil {
		t.Fatalf("ReleaseQuarantinedUnder: %v", err)
	}
	if release.Found != 2 || len(release.Remaining) != 0 || len(release.TransactionIDs) != 1 {
		t.Errorf("unexpected result: %+v", release)
	}
	if len(server.removes) != 1 || len(server.removes[0]) != 2 {
		t.Fatalf("want one release naming two identities, got %v", server.removes)
	}
	for _, identity := range server.removes[0] {
		if scope := identity.(map[string]any)["scope"].(string); !scopeWithin(scope, "aws/r-abcd/ou-1") {
			t.Errorf("released an identity outside the scope: %v", identity)
		}
	}
	if len(server.rows) != 1 || server.rows[0].Name != "S" {
		t.Errorf("the sibling whose id begins with the scope's must be left alone, rows: %v", server.rows)
	}
}

func TestReleaseQuarantinedUnderReportsWhatIsStillQuarantined(t *testing.T) {
	server := &releaseServer{
		rows: []QuarantinedIdentity{
			{ResourceID: "arn:aws:iam::111111111111:role/A", Scope: "aws/r-abcd/111111111111"},
			{ResourceID: "arn:aws:iam::111111111111:role/Stuck", Scope: "aws/r-abcd/111111111111"},
		},
		stuck: map[string]bool{"arn:aws:iam::111111111111:role/Stuck": true},
	}
	c := gqlClient(t, nil, server.respond)

	release, err := c.ReleaseQuarantinedUnder(context.Background(), "aws/r-abcd", "aws/r-abcd/111111111111", time.Second)
	if err != nil {
		t.Fatalf("ReleaseQuarantinedUnder: %v", err)
	}
	if len(release.Remaining) != 1 || release.Remaining[0].ResourceID != "arn:aws:iam::111111111111:role/Stuck" {
		t.Errorf("want the identity the platform left behind, got %+v", release.Remaining)
	}
}

func TestReleaseQuarantinedUnderSendsNothingWhenNothingIsQuarantined(t *testing.T) {
	server := &releaseServer{}
	c := gqlClient(t, nil, server.respond)
	release, err := c.ReleaseQuarantinedUnder(context.Background(), "aws/r-abcd", "aws/r-abcd/111111111111", time.Second)
	if err != nil || release.Found != 0 {
		t.Fatalf("ReleaseQuarantinedUnder = %+v, %v", release, err)
	}
	if len(server.removes) != 0 {
		t.Error("a release with no identities releases everything under the root; it must never be sent")
	}
}

func TestReleaseQuarantinedUnderReleasesInBatches(t *testing.T) {
	server := largeQuarantine(quarantineReleaseBatch + 3)
	c := gqlClient(t, nil, server.respond)
	release, err := c.ReleaseQuarantinedUnder(context.Background(), "aws/r-abcd", "aws/r-abcd/111111111111", time.Second)
	if err != nil {
		t.Fatalf("ReleaseQuarantinedUnder: %v", err)
	}
	if len(server.removes) != 2 || len(server.removes[0]) != quarantineReleaseBatch || len(server.removes[1]) != 3 {
		t.Errorf("want batches of %d and 3, got %d batches", quarantineReleaseBatch, len(server.removes))
	}
	if release.Found != quarantineReleaseBatch+3 || len(release.Remaining) != 0 {
		t.Errorf("unexpected result: found %d, remaining %d", release.Found, len(release.Remaining))
	}
}
