package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const approvalPolicy = `
pins: {disabled: true}
scan: {tools: off}
policy:
  rules:
    - {name: sends, tool: send_email, action: require_approval}
`

// waitPending waits until n calls are waiting.
func waitPending(t *testing.T, a *Approvals, n int) []PendingApproval {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		p := a.Pending()
		if len(p) == n {
			return p
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d waiting; want %d", len(p), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestApprovals(t *testing.T) {
	a := NewApprovals(ApprovalOptions{Timeout: time.Minute})
	e := newEngine(t, approvalPolicy, Options{Approver: a})
	ctx := context.Background()

	done := make(chan Decision, 1)
	go func() {
		done <- e.CheckCall(ctx, Call{
			Server: "sim", Tool: "send_email", Args: map[string]any{"to": "x@example.com"},
			Caller: "spiffe://lab/agent/a", Task: "t1", Taint: TaintTainted, TaintSource: "tool:fetch",
			DestPinned: map[string]bool{"to": false}, ID: "call-1",
		})
	}()
	p := waitPending(t, a, 1)[0]
	r := p.Request
	if p.ID == "" || p.ID == "call-1" || len(p.ID) < 16 {
		t.Errorf("approval ID %q", p.ID)
	}
	if r.Caller != "spiffe://lab/agent/a" || r.Task != "t1" || r.Taint != "tainted" || r.TaintSource != "tool:fetch" ||
		r.CallID != "call-1" || string(r.Args) != `{"to":"x@example.com"}` || r.Rule != "sends" {
		t.Errorf("request = %+v", r)
	}

	// who decided must be short, printable text
	for _, by := range []string{"", "x\u202e", strings.Repeat("b", 65)} {
		if err := a.Decide(p.ID, true, by); err == nil {
			t.Errorf("Decide accepted by %q", by)
		}
	}
	if len(a.Pending()) != 1 {
		t.Fatal("a refused Decide decided anyway")
	}
	if err := a.Decide(p.ID, true, "alice"); err != nil {
		t.Fatal(err)
	}
	d := <-done
	if !d.Allowed || d.Code != CodeApprovalApproved || d.Approval == nil || d.Approval.Outcome != Approved || d.Approval.By != "alice" || d.Approval.Outcome.String() != "approved" {
		t.Errorf("decision = %+v %+v", d, d.Approval)
	}
	if err := a.Decide(p.ID, true, "alice"); !errors.Is(err, ErrNotWaiting) {
		t.Errorf("deciding twice: %v", err)
	}
	if err := a.Decide("call-1", true, "alice"); !errors.Is(err, ErrNotWaiting) {
		t.Errorf("deciding by the host's call ID: %v", err)
	}
}

// Two callers using the same call ID: deciding one decides only that one.
func TestApprovalIDsAreTheEngines(t *testing.T) {
	a := NewApprovals(ApprovalOptions{Timeout: time.Minute})
	e := newEngine(t, approvalPolicy, Options{Approver: a})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := map[string]chan Decision{"a": make(chan Decision, 1), "b": make(chan Decision, 1)}
	for caller, ch := range results {
		go func() { ch <- e.CheckCall(ctx, Call{Server: "sim", Tool: "send_email", Caller: caller, ID: "same"}) }()
	}
	pending := waitPending(t, a, 2)
	if pending[0].ID == pending[1].ID {
		t.Fatal("two approvals share an ID")
	}
	for _, p := range pending {
		if p.Request.Caller == "b" {
			if err := a.Decide(p.ID, false, "bob"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if d := <-results["b"]; d.Code != CodeApprovalDenied || d.Caller != "b" || d.Approval.By != "bob" {
		t.Errorf("B: %+v", d)
	}
	if left := a.Pending(); len(left) != 1 || left[0].Request.Caller != "a" {
		t.Errorf("still waiting: %+v", left)
	}
	cancel()
	if d := <-results["a"]; d.Code != CodeApprovalCancelled || d.Approval.By != "" {
		t.Errorf("A after its caller gave up: %+v", d)
	}
}

// One caller filling its queue doesn't refuse another's approvals.
func TestApprovalQueuesArePerCaller(t *testing.T) {
	a := NewApprovals(ApprovalOptions{Timeout: time.Minute})
	e := newEngine(t, approvalPolicy, Options{Approver: a})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := range 32 {
		go e.CheckCall(ctx, Call{Server: "sim", Tool: "send_email", Caller: "a", ID: fmt.Sprint(i)})
	}
	waitPending(t, a, 32)
	if d := e.CheckCall(ctx, Call{Server: "sim", Tool: "send_email", Caller: "a"}); d.Code != CodeApprovalRefused {
		t.Errorf("A past its cap: %+v", d)
	}
	done := make(chan Decision, 1)
	go func() { done <- e.CheckCall(ctx, Call{Server: "sim", Tool: "send_email", Caller: "b"}) }()
	for _, p := range waitPending(t, a, 33) {
		if p.Request.Caller == "b" {
			if err := a.Decide(p.ID, true, "carol"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if d := <-done; d.Code != CodeApprovalApproved {
		t.Errorf("B: %+v", d)
	}
}

func TestApprovalsExpire(t *testing.T) {
	a := NewApprovals(ApprovalOptions{Timeout: 30 * time.Millisecond})
	e := newEngine(t, approvalPolicy, Options{Approver: a})
	d := e.CheckCall(context.Background(), Call{Server: "sim", Tool: "send_email", Caller: "a"})
	if d.Allowed || d.Code != CodeApprovalExpired || d.Approval == nil || d.Approval.By != "" || d.Approval.Waited < 30*time.Millisecond {
		t.Errorf("decision = %+v", d)
	}
	if a.Timeout() != 30*time.Millisecond {
		t.Errorf("Timeout = %v", a.Timeout())
	}
}

// What Pending hands the host is its own copy: changing it, say to redact
// it for display, changes neither what was approved nor what is sent.
func TestPendingIsACopy(t *testing.T) {
	a := NewApprovals(ApprovalOptions{Timeout: time.Minute})
	e := newEngine(t, approvalPolicy, Options{Approver: a})
	done := make(chan Decision, 1)
	go func() {
		done <- e.CheckCall(context.Background(), Call{
			Server: "sim", Tool: "send_email", Args: map[string]any{"to": "alice@example.com"},
			DestPinned: map[string]bool{"to": true},
		})
	}()
	p := waitPending(t, a, 1)[0]
	copy(p.Request.Args[len(p.Request.Args)-5:], "mal\"}")
	p.Request.DestPinned["to"] = false
	p.Request.DestPinned["cc"] = true
	again := a.Pending()[0].Request
	if string(again.Args) != `{"to":"alice@example.com"}` || len(again.DestPinned) != 1 || !again.DestPinned["to"] {
		t.Errorf("Pending after the host changed its copy: %s %v", again.Args, again.DestPinned)
	}
	if err := a.Decide(p.ID, true, "alice"); err != nil {
		t.Fatal(err)
	}
	if d := <-done; string(d.Forward) != `{"to":"alice@example.com"}` {
		t.Errorf("Forward = %s", d.Forward)
	}
}

// wrapping is a host's Approver that records each request, then asks an
// Approvals: the engine must still get who decided.
type wrapping struct {
	*Approvals
	asked chan ApprovalRequest
}

func (w wrapping) AskBy(ctx context.Context, r ApprovalRequest) (ApprovalOutcome, string) {
	w.asked <- r
	return w.Approvals.AskBy(ctx, r)
}

// onlyAsk is an Approver without AskBy.
type onlyAsk struct{ a *Approvals }

func (o onlyAsk) Ask(ctx context.Context, r ApprovalRequest) ApprovalOutcome { return o.a.Ask(ctx, r) }

func (o onlyAsk) Timeout() time.Duration { return o.a.Timeout() }

func TestWrappingApproverKeepsWhoDecided(t *testing.T) {
	for _, c := range []struct {
		name   string
		wrap   func(*Approvals) Approver
		wantBy string
	}{
		{"ApproverBy", func(a *Approvals) Approver { return wrapping{a, make(chan ApprovalRequest, 1)} }, "alice"},
		{"Ask only", func(a *Approvals) Approver { return onlyAsk{a} }, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := NewApprovals(ApprovalOptions{Timeout: time.Minute})
			e := newEngine(t, approvalPolicy, Options{Approver: c.wrap(a)})
			done := make(chan Decision, 1)
			go func() {
				done <- e.CheckCall(context.Background(), Call{Server: "sim", Tool: "send_email", Args: map[string]any{}, ID: "call-1"})
			}()
			p := waitPending(t, a, 1)[0]
			if err := a.Decide(p.ID, true, "alice"); err != nil {
				t.Fatal(err)
			}
			d := <-done
			if !d.Allowed || d.Approval == nil || d.Approval.By != c.wantBy {
				t.Errorf("decision = %+v %+v; want By %q", d, d.Approval, c.wantBy)
			}
		})
	}
}

func TestApprovalsAskByAndGet(t *testing.T) {
	a := NewApprovals(ApprovalOptions{Timeout: time.Minute})
	type result struct {
		o  ApprovalOutcome
		by string
	}
	done := make(chan result, 1)
	go func() {
		o, by := a.AskBy(context.Background(), ApprovalRequest{Tool: "send_email", Server: "sim", Rule: HoldRule, Hold: "tainted send", CallID: "call-1"})
		done <- result{o, by}
	}()
	p := waitPending(t, a, 1)[0]
	got, ok := a.Get(p.ID)
	if !ok || got.ID != p.ID || got.Request.CallID != "call-1" || got.Request.Rule != HoldRule || !got.Expires.Equal(p.Expires) {
		t.Errorf("Get = %+v, %v; Pending had %+v", got, ok, p)
	}
	if _, ok := a.Get("call-1"); ok {
		t.Error("Get found a call by the host's ID")
	}
	got.Request.DestPinned = map[string]bool{"to": true}
	if again, _ := a.Get(p.ID); again.Request.DestPinned != nil {
		t.Error("Get shares its request with the caller")
	}
	if err := a.Decide(p.ID, false, "bob"); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.o != Denied || r.by != "bob" {
		t.Errorf("AskBy = %v, %q", r.o, r.by)
	}
	if _, ok := a.Get(p.ID); ok {
		t.Error("Get found a decided call")
	}
}

func TestHeldCallNamesHoldRule(t *testing.T) {
	a := NewApprovals(ApprovalOptions{Timeout: time.Minute})
	e := newEngine(t, "pins: {disabled: true}\nscan: {tools: off}\n", Options{Approver: a})
	done := make(chan Decision, 1)
	go func() {
		done <- e.CheckCall(context.Background(), Call{Server: "sim", Tool: "send_email", Args: map[string]any{}, Hold: "tainted send"})
	}()
	p := waitPending(t, a, 1)[0]
	if p.Request.Rule != HoldRule {
		t.Errorf("request rule = %q", p.Request.Rule)
	}
	if err := a.Decide(p.ID, false, "bob"); err != nil {
		t.Fatal(err)
	}
	if d := <-done; d.Rule != HoldRule {
		t.Errorf("decision rule = %q", d.Rule)
	}
}

func TestConfigApprovalRules(t *testing.T) {
	for policy, want := range map[string]string{
		"": "",
		"policy: {rules: [{name: a, tool: x, action: require_approval}, {name: b, tool: y, action: deny}, {name: c, tool: z, action: require_approval}]}": "a,c",
		"policy: {rules: [{name: a, tool: x, action: require_approval, log_only: true}, {tool: z, action: require_approval}]}":                            "rule 2",
		"policy: {log_only: true, rules: [{name: a, tool: x, action: require_approval}]}":                                                                 "",
	} {
		cfg, err := Parse([]byte(policy), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(cfg.ApprovalRules(), ","); got != want {
			t.Errorf("%s: ApprovalRules = %q, want %q", policy, got, want)
		}
	}
}

// fixedBy approves every call and says it was by.
type fixedBy string

func (f fixedBy) Ask(context.Context, ApprovalRequest) ApprovalOutcome { return Approved }
func (f fixedBy) Timeout() time.Duration                               { return time.Minute }
func (f fixedBy) AskBy(context.Context, ApprovalRequest) (ApprovalOutcome, string) {
	return Approved, string(f)
}

// An ApproverBy's who-decided is held to Decide's rules; breaking them
// denies the call.
func TestApproverByMustSayWhoDecidedPlainly(t *testing.T) {
	for _, c := range []struct {
		by      string
		allowed bool
	}{
		{"alice", true},
		{"", true},
		{"alice\nbob", false},
		{"x\u202e", false},
		{"\x1b[31malice", false},
		{strings.Repeat("b", 65), false},
	} {
		e := newEngine(t, approvalPolicy, Options{Approver: fixedBy(c.by)})
		d := e.CheckCall(context.Background(), Call{Server: "sim", Tool: "send_email", Args: map[string]any{}})
		if d.Allowed != c.allowed || d.Approval == nil {
			t.Errorf("by %q: decision = %+v %+v", c.by, d, d.Approval)
			continue
		}
		if want := map[bool]string{true: c.by, false: ""}[c.allowed]; d.Approval.By != want {
			t.Errorf("by %q: Approval.By = %q, want %q", c.by, d.Approval.By, want)
		}
		if !c.allowed && (d.Approval.Outcome != Denied || d.Code != CodeApprovalDenied) {
			t.Errorf("by %q: %v %v, want denied", c.by, d.Approval.Outcome, d.Code)
		}
	}
}
