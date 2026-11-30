package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// A call nobody has called clean counts as tainted.
func TestTaintVariables(t *testing.T) {
	p := mustCompile(t, `
rules:
  - name: tainted-sink
    tool: send_email
    when: tainted && !dest_pinned[?"to"].orValue(false)
    action: require_approval
  - name: known
    tool: probe
    when: taint_known && taint_source == "tool:fetch" && caller == "spiffe://a" && task == "t1"
    action: deny
`)
	for _, c := range []struct {
		call Call
		want Action
	}{
		{Call{Tool: "send_email"}, RequireApproval}, // nothing said: tainted
		{Call{Tool: "send_email", Taint: TaintTainted, TaintSource: "tool:fetch"}, RequireApproval},
		{Call{Tool: "send_email", Taint: TaintClean}, Allow},
		{Call{Tool: "send_email", Taint: TaintTainted, DestPinned: map[string]bool{"to": true}}, Allow},
		{Call{Tool: "send_email", Taint: TaintTainted, DestPinned: map[string]bool{"cc": true}}, RequireApproval},
		{Call{Tool: "probe", Caller: "spiffe://a", Task: "t1", Taint: TaintTainted, TaintSource: "tool:fetch"}, Deny},
		{Call{Tool: "probe", Caller: "spiffe://a", Task: "t1", TaintSource: "tool:fetch"}, Allow}, // not known
	} {
		if d := p.Check(c.call); d.Action != c.want {
			t.Errorf("%+v: %v (%s); want %v", c.call, d.Action, d.Reason, c.want)
		}
	}
}

func TestRateLimitPer(t *testing.T) {
	p := mustCompile(t, `
rules:
  - name: global
    tool: g
    rate_limit: 2/hour
  - name: per-caller
    tool: c
    rate_limit: 2/hour
    per: caller
  - name: per-task
    tool: k
    rate_limit: 1/hour
    per: task
`)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	allowed := func(tool, caller, task string) bool {
		return !p.Check(Call{Tool: tool, Caller: caller, Task: task, Time: now}).Blocked()
	}
	// The default counts every caller together, as before.
	ga, gb, gc := allowed("g", "a", ""), allowed("g", "b", ""), allowed("g", "c", "")
	if !ga || !gb || gc {
		t.Error("global: the limit isn't shared")
	}
	// Per caller: A using up its budget leaves B's alone.
	first, second, third := allowed("c", "a", ""), allowed("c", "a", ""), allowed("c", "a", "")
	if !first || !second || third {
		t.Error("per caller: A's limit")
	}
	if !allowed("c", "b", "") {
		t.Error("per caller: B was limited by A's calls")
	}
	// Per task, and a task name doesn't cross callers.
	t1, again, t2, other := allowed("k", "a", "t1"), allowed("k", "a", "t1"), allowed("k", "a", "t2"), allowed("k", "b", "t1")
	if !t1 || again || !t2 || !other {
		t.Error("per task")
	}
	if info, _ := p.RulesFor("c"); info[0].RateLimit != "2/hour per caller" {
		t.Errorf("RulesFor = %+v", info)
	}
}

// Rotating callers can't get more calls through than the limit allows
// each of them, and the limiters kept stay bounded.
func TestRateLimitPerCallerIsBounded(t *testing.T) {
	p := mustCompile(t, "rules:\n  - {name: r, tool: x, rate_limit: 1/hour, per: caller}\n")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	passed := 0
	for i := range 3 * maxPrincipals {
		if !p.Check(Call{Tool: "x", Caller: fmt.Sprint("caller-", i), Time: now}).Blocked() {
			passed++
		}
	}
	if passed != maxPrincipals {
		t.Errorf("%d callers got a call through; want %d, then none while every window is live", passed, maxPrincipals)
	}
	if n := len(p.rules[0].limit.m); n > maxPrincipals {
		t.Errorf("%d limiters kept", n)
	}
	// Once the windows have passed, new callers get room again.
	later := now.Add(2 * time.Hour)
	if p.Check(Call{Tool: "x", Caller: "new", Time: later}).Blocked() {
		t.Error("a new caller after the windows passed was limited")
	}
	// A caller limited before is still limited inside its window.
	if !p.Check(Call{Tool: "x", Caller: "new", Time: later.Add(time.Minute)}).Blocked() {
		t.Error("eviction reset a live limit")
	}
}

func TestPerNeedsARateLimit(t *testing.T) {
	for _, src := range []string{
		"rules:\n  - {tool: x, action: deny, per: caller}\n",
		"rules:\n  - {tool: x, rate_limit: 1/min, per: tenant}\n",
	} {
		var s Spec
		if err := yaml.Unmarshal([]byte(src), &s); err != nil {
			t.Fatal(err)
		}
		if _, err := Compile(s); err == nil || !strings.Contains(err.Error(), "per") {
			t.Errorf("%q: %v", src, err)
		}
	}
}
