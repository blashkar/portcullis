package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/blashkar/portcullis/internal/approval"
)

// Approvals keeps the calls waiting for a person's decision: an Approver
// the host can use instead of writing its own. The host lists them with
// Pending and decides with Decide, from whatever interface it has. Each
// caller can have 32 waiting, and 1,024 can wait in all; more are refused
// (CodeApprovalRefused), so one looping agent can't crowd out the others.
type Approvals struct {
	b *approval.Broker
}

// ApprovalOptions configure Approvals.
type ApprovalOptions struct {
	// Timeout is how long a call waits for a decision before it is denied
	// (CodeApprovalExpired); 0 means two minutes. Keep it under the
	// caller's own timeout.
	Timeout time.Duration
	// OnChange, if set, is called whenever the waiting calls change.
	OnChange func()
}

// NewApprovals returns an empty Approvals. Pass it as Options.Approver.
func NewApprovals(o ApprovalOptions) *Approvals {
	return &Approvals{b: approval.NewBroker(o.Timeout, o.OnChange)}
}

// PendingApproval is a call waiting for a decision.
type PendingApproval struct {
	// ID is what Decide takes. The engine makes it at random; it is never
	// the host's Call.ID, which is in Request.CallID.
	ID      string
	Time    time.Time // when it started waiting
	Expires time.Time
	Request ApprovalRequest
}

// Pending returns the calls waiting for a decision, oldest first.
func (a *Approvals) Pending() []PendingApproval {
	reqs := a.b.Pending()
	out := make([]PendingApproval, len(reqs))
	for i, r := range reqs {
		out[i] = PendingApproval{ID: r.ID, Time: r.Time, Expires: r.Expires, Request: publicRequest(r)}
	}
	return out
}

// ErrNotWaiting is returned by Decide for an ID that isn't waiting: it was
// decided already, expired, was cancelled, or never existed.
var ErrNotWaiting = approval.ErrNotWaiting

// Decide approves or denies a waiting call. by says who decided, such as a
// person's name or "approve-all"; it must be printable text of at most 64
// bytes, and it comes back in the call's Decision.Approval.By.
func (a *Approvals) Decide(id string, approve bool, by string) error {
	if by == "" {
		return errors.New("engine: Decide needs to say who decided")
	}
	if err := printable(by, 64); err != nil {
		return fmt.Errorf("engine: by: %w", err)
	}
	return a.b.DecideBy(id, approve, by)
}

// Get returns the waiting call with the given ID, as Pending lists it.
// It reports false for an ID that isn't waiting.
func (a *Approvals) Get(id string) (PendingApproval, bool) {
	r, ok := a.b.Get(id)
	if !ok {
		return PendingApproval{}, false
	}
	return PendingApproval{ID: r.ID, Time: r.Time, Expires: r.Expires, Request: publicRequest(r)}, true
}

// Ask and Timeout make Approvals an Approver.
func (a *Approvals) Ask(ctx context.Context, r ApprovalRequest) ApprovalOutcome {
	o, _ := a.AskBy(ctx, r)
	return o
}

// AskBy is Ask that also returns who decided, as Decide was told; "" if
// nobody did. It makes Approvals an ApproverBy, so a host's Approver that
// wraps one can pass who decided on.
func (a *Approvals) AskBy(ctx context.Context, r ApprovalRequest) (ApprovalOutcome, string) {
	o, by := a.b.AskBy(ctx, internalRequest(r))
	return ApprovalOutcome(o), by
}

// Timeout returns how long a call waits for a decision.
func (a *Approvals) Timeout() time.Duration { return a.b.Timeout() }

// publicRequest copies r for the host, sharing nothing with it.
func publicRequest(r approval.Request) ApprovalRequest {
	return ApprovalRequest{
		Tool: r.Tool, Server: r.Server, Args: bytes.Clone(r.Args), Rule: r.Rule, Reason: r.Reason,
		Caller: r.Caller, Task: r.Task, Taint: r.Taint, TaintSource: r.TaintSource,
		DestPinned: maps.Clone(r.DestPinned), Hold: r.Hold, CallID: r.CallID,
	}
}

func internalRequest(r ApprovalRequest) approval.Request {
	return approval.Request{
		Tool: r.Tool, Server: r.Server, Args: r.Args, Rule: r.Rule, Reason: r.Reason,
		Caller: r.Caller, Task: r.Task, Taint: r.Taint, TaintSource: r.TaintSource,
		DestPinned: r.DestPinned, Hold: r.Hold, CallID: r.CallID,
	}
}
