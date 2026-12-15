package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"
)

const thirdPartiesResponse = `{"data":{"ThirdParties":{"items":[
  {"thirdPartyId":"tp-zeta","thirdPartyFriendlyName":"Zeta Monitoring",
   "thirdPartyAccounts":["222222222222","111111111111"],
   "status":{"state":"blocked","pending":true},
   "source":"supersonrai","displayOnly":false},
  {"thirdPartyId":"tp-alpha","thirdPartyFriendlyName":"Alpha Backup",
   "thirdPartyAccounts":null,
   "status":{"state":"GRANTED","pending":false},
   "source":"unknown","displayOnly":true},
  {"thirdPartyId":"tp-alpha","thirdPartyFriendlyName":"Alpha Backup again",
   "status":{"state":"GRANTED","pending":false}},
  {"thirdPartyId":"","thirdPartyFriendlyName":"nameless"}
]}}}`

const thirdPartyCatalogResponse = `{"data":{"ListThirdParties":{"items":[
  {"thirdPartyId":"tp-alpha","thirdPartyFriendlyName":"Alpha Backup"},
  {"thirdPartyId":"tp-unseen","thirdPartyFriendlyName":"Unseen Vendor"}
]}}}`

type thirdPartyCall struct {
	Query     string
	Variables map[string]any
}

// thirdPartyClient answers each operation from responses, keyed by the
// operation's root field, and records what was sent.
func thirdPartyClient(t *testing.T, responses map[string]string, calls *[]thirdPartyCall) *Client {
	t.Helper()
	return newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Errorf("request body is not JSON: %v", err)
		}
		if calls != nil {
			*calls = append(*calls, thirdPartyCall{Query: req.Query, Variables: req.Variables})
		}
		// Longest first: ListThirdParties also contains ThirdParties.
		fields := make([]string, 0, len(responses))
		for field := range responses {
			fields = append(fields, field)
		}
		sort.Slice(fields, func(i, j int) bool { return len(fields[i]) > len(fields[j]) })
		for _, field := range fields {
			if strings.Contains(req.Query, field+"(") || strings.Contains(req.Query, field+" {") {
				_, _ = w.Write([]byte(responses[field]))
				return
			}
		}
		t.Errorf("unexpected operation: %s", req.Query)
		http.Error(w, "unexpected operation", http.StatusBadRequest)
	})
}

func TestThirdPartiesNormalizesSortsAndDedupes(t *testing.T) {
	c := thirdPartyClient(t, map[string]string{"ThirdParties": thirdPartiesResponse}, nil)
	parties, err := c.ThirdParties(context.Background(), "aws/r-abcd")
	if err != nil {
		t.Fatalf("ThirdParties: %v", err)
	}
	if len(parties) != 2 {
		t.Fatalf("got %d third parties, want 2 after dropping the duplicate and the nameless row", len(parties))
	}
	alpha, zeta := parties[0], parties[1]
	if alpha.ID != "tp-alpha" || zeta.ID != "tp-zeta" {
		t.Fatalf("not sorted by id: %q, %q", alpha.ID, zeta.ID)
	}
	if alpha.Name != "Alpha Backup" || !alpha.DisplayOnly || alpha.Status != ThirdPartyGranted {
		t.Errorf("alpha read wrong: %+v", alpha)
	}
	if alpha.AccountIDs == nil || len(alpha.AccountIDs) != 0 {
		t.Errorf("a null account list should read as empty, got %#v", alpha.AccountIDs)
	}
	if zeta.Status != ThirdPartyBlocked || !zeta.Pending {
		t.Errorf("zeta read wrong: %+v", zeta)
	}
	if got := strings.Join(zeta.AccountIDs, ","); got != "111111111111,222222222222" {
		t.Errorf("account ids = %q, want them sorted", got)
	}
}

// TestThirdPartiesQueryIsUnpaginated: the platform adds third parties that
// were decided on but never observed only to a request with no limit or
// offset. Paging the list would hide a third party blocked ahead of time from
// the resource that blocked it.
func TestThirdPartiesQueryIsUnpaginated(t *testing.T) {
	for _, word := range []string{"limit", "offset"} {
		if strings.Contains(thirdPartiesQuery, word) {
			t.Errorf("the third parties query must not send %s", word)
		}
	}
}

func TestThirdPartyAccessReadsAListedThirdParty(t *testing.T) {
	var calls []thirdPartyCall
	c := thirdPartyClient(t, map[string]string{"ThirdParties": thirdPartiesResponse}, &calls)
	access, err := c.ThirdPartyAccess(context.Background(), "aws/r-abcd/123456789012", "tp-zeta")
	if err != nil {
		t.Fatalf("ThirdPartyAccess: %v", err)
	}
	if access.Status != ThirdPartyBlocked || !access.Pending || access.Name != "Zeta Monitoring" || access.FromMode {
		t.Errorf("got %+v", access)
	}
	if len(calls) != 1 {
		t.Errorf("a listed third party should need one request, made %d", len(calls))
	}
}

// TestThirdPartyAccessFallsBackToTheMode: an account does not list a third
// party that has never reached it and that nobody has decided on, but the
// third party still has an access state there -- the one the mode gives it.
func TestThirdPartyAccessFallsBackToTheMode(t *testing.T) {
	cases := map[string]string{
		"DEFAULT_GRANTED": ThirdPartyGranted,
		"DEFAULT_BLOCKED": ThirdPartyBlocked,
		"MIXED":           ThirdPartyModeMixed,
	}
	for mode, want := range cases {
		t.Run(mode, func(t *testing.T) {
			c := thirdPartyClient(t, map[string]string{
				"ThirdParties":         thirdPartiesResponse,
				"ListThirdParties":     thirdPartyCatalogResponse,
				"ThirdPartyModeStatus": `{"data":{"ThirdPartyModeStatus":{"state":"` + mode + `","pending":true}}}`,
			}, nil)
			access, err := c.ThirdPartyAccess(context.Background(), "aws/r-abcd/123456789012", "tp-unseen")
			if err != nil {
				t.Fatalf("ThirdPartyAccess: %v", err)
			}
			if access.Status != want || access.Name != "Unseen Vendor" || !access.Pending || !access.FromMode {
				t.Errorf("got %+v, want status %q", access, want)
			}
		})
	}
}

func TestThirdPartyAccessNotFound(t *testing.T) {
	c := thirdPartyClient(t, map[string]string{
		"ThirdParties":     thirdPartiesResponse,
		"ListThirdParties": thirdPartyCatalogResponse,
	}, nil)
	_, err := c.ThirdPartyAccess(context.Background(), "aws/r-abcd/123456789012", "tp-nonexistent")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("got %v, want ErrNotFound", err)
	}
}

func TestThirdPartyModeReadsStateAndPending(t *testing.T) {
	c := thirdPartyClient(t, map[string]string{
		"ThirdPartyModeStatus": `{"data":{"ThirdPartyModeStatus":{"state":"DEFAULT_BLOCKED","pending":true}}}`,
	}, nil)
	mode, err := c.ThirdPartyMode(context.Background(), "aws/r-abcd")
	if err != nil {
		t.Fatalf("ThirdPartyMode: %v", err)
	}
	if mode.State != ThirdPartyModeBlocked || !mode.Pending {
		t.Errorf("got %+v", mode)
	}
}

// TestSetThirdPartyModeSendsNoApplyAtScope: the console sets a mode without
// it, and that is the path this follows.
func TestSetThirdPartyModeSendsNoApplyAtScope(t *testing.T) {
	var calls []thirdPartyCall
	c := thirdPartyClient(t, map[string]string{
		"SetThirdPartyControlMode": `{"data":{"SetThirdPartyControlMode":{"success":true}}}`,
	}, &calls)
	if err := c.SetThirdPartyMode(context.Background(), "aws/r-abcd", ThirdPartyModeBlocked); err != nil {
		t.Fatalf("SetThirdPartyMode: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("made %d requests, want 1", len(calls))
	}
	if calls[0].Variables["mode"] != ThirdPartyModeBlocked || calls[0].Variables["scope"] != "aws/r-abcd" {
		t.Errorf("variables = %v", calls[0].Variables)
	}
	if strings.Contains(calls[0].Query, "applyAtScope") {
		t.Error("the mode mutation must not send applyAtScope")
	}
}

func TestSetThirdPartyModeReportsFailure(t *testing.T) {
	c := thirdPartyClient(t, map[string]string{
		"SetThirdPartyControlMode": `{"data":{"SetThirdPartyControlMode":{"success":false}}}`,
	}, nil)
	if err := c.SetThirdPartyMode(context.Background(), "aws/r-abcd", ThirdPartyModeBlocked); err == nil {
		t.Error("success: false must be an error")
	}
}

func TestAllowAndDenySendTheAccountAndThirdParty(t *testing.T) {
	var calls []thirdPartyCall
	c := thirdPartyClient(t, map[string]string{
		"AllowThirdPartyAccess": `{"data":{"AllowThirdPartyAccess":{"success":true}}}`,
		"DenyThirdPartyAccess":  `{"data":{"DenyThirdPartyAccess":{"success":true}}}`,
	}, &calls)
	ctx := context.Background()
	if err := c.DenyThirdParty(ctx, "aws/r-abcd/123456789012", "tp-zeta"); err != nil {
		t.Fatalf("DenyThirdParty: %v", err)
	}
	if err := c.AllowThirdParty(ctx, "aws/r-abcd/123456789012", "tp-zeta"); err != nil {
		t.Fatalf("AllowThirdParty: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("made %d requests, want 2", len(calls))
	}
	if !strings.Contains(calls[0].Query, "DenyThirdPartyAccess") || !strings.Contains(calls[1].Query, "AllowThirdPartyAccess") {
		t.Error("deny and allow went to the wrong mutations")
	}
	for _, call := range calls {
		input, _ := call.Variables["input"].(map[string]any)
		if input["scope"] != "aws/r-abcd/123456789012" || input["thirdPartyId"] != "tp-zeta" || input["applyAtScope"] != false {
			t.Errorf("input = %v", input)
		}
	}
}

// TestThirdPartyAccessMutationsAreNotRetried: the platform withdraws a staged
// change that is asked for twice, so a retry after a response lost to a 5xx
// would undo the change it was retrying.
func TestThirdPartyAccessMutationsAreNotRetried(t *testing.T) {
	requests := 0
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		requests++
		http.Error(w, "bad gateway", http.StatusBadGateway)
	})
	if err := c.DenyThirdParty(context.Background(), "aws/r-abcd/123456789012", "tp-zeta"); err == nil {
		t.Fatal("expected an error")
	}
	if err := c.AllowThirdParty(context.Background(), "aws/r-abcd/123456789012", "tp-zeta"); err == nil {
		t.Fatal("expected an error")
	}
	if requests != 2 {
		t.Errorf("made %d requests for two mutations; neither may be retried", requests)
	}
}
