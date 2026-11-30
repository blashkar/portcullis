// Package core holds portcullis's checks: the policy and approvals for a
// tool call, pinning and scanning definitions, and redacting and checking
// what servers send back for prompt injection. The MCP gateway and the
// public engine package both use it, so the two can't drift apart.
package core

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/blashkar/portcullis/internal/pin"
	"github.com/blashkar/portcullis/internal/policy"
	"github.com/blashkar/portcullis/internal/redact"
)

// PinStore pins definitions. *pin.Store implements it.
type PinStore interface {
	Check(server string, firstRun bool, defs map[string]pin.Definition) (map[string]pin.Status, error)
}

// Options configure the checks.
type Options struct {
	Logger   *slog.Logger
	Policy   *policy.Policy // nil allows every call
	Approver Approver       // nil blocks calls that need approval
	Pins     PinStore       // nil turns pinning off
	Scan     ScanOptions
	Redactor *redact.Redactor // nil turns redaction off
	Inject   InjectOptions
	// KeepWithheld keeps the text of what is withheld as an injection in
	// the Note, for an audit log.
	KeepWithheld bool
}

// Core runs the checks. It is safe for concurrent use.
type Core struct {
	opts Options
	log  *slog.Logger
}

// New returns a Core.
func New(opts Options) *Core {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &Core{opts: opts, log: opts.Logger}
}

// Options returns the options the Core was made with.
func (c *Core) Options() Options { return c.opts }

// CheckCall decodes a tool call's arguments and decides whether it may go
// ahead, waiting for a person's approval if the policy asks for one. tool
// is the name the policy matches. It returns the arguments to forward,
// encoded from exactly what was checked, or the error the caller gets.
func (c *Core) CheckCall(ctx context.Context, tool, server string, raw json.RawMessage) (json.RawMessage, error) {
	args, forward, err := decodeArgs(raw)
	if err != nil {
		return nil, invalidParams(err)
	}
	return forward, c.decide(ctx, tool, server, args, forward, CallContext{})
}

// CallContext is what a host says about a call. The zero value says
// nothing: the call counts as tainted, and nothing forces a hold.
type CallContext struct {
	Caller, Task string
	Taint        policy.Taint
	TaintSource  string
	DestPinned   map[string]bool
	// Hold asks for a person's approval, with this reason, whatever the
	// policy says. It never skips the policy: a call the policy blocks
	// stays blocked.
	Hold string
	ID   string // the host's ID for the call, shown with its approval
}

// CheckArgs is CheckCall for arguments already decoded, as with
// json.Decoder.UseNumber, with what the host says about the call. args
// isn't changed or kept; nil means none.
func (c *Core) CheckArgs(ctx context.Context, tool, server string, args map[string]any, cc CallContext) (json.RawMessage, error) {
	if args == nil {
		return nil, c.decide(ctx, tool, server, map[string]any{}, nil, cc)
	}
	forward, err := encodeArgs(CopyValue(args).(map[string]any))
	if err != nil {
		return nil, invalidParams(err)
	}
	// Check what will be forwarded, decoded the way a server will.
	checked, _, err := decodeArgs(forward)
	if err != nil {
		return nil, invalidParams(err)
	}
	return forward, c.decide(ctx, tool, server, checked, forward, cc)
}

// HoldRule is the rule named in a decision to hold a call because the host
// asked for it.
const HoldRule = "hold"

func (c *Core) decide(ctx context.Context, tool, server string, args map[string]any, forward json.RawMessage, cc CallContext) error {
	if c.opts.Policy == nil && cc.Hold == "" {
		return nil
	}
	d := policy.Decision{Action: policy.Allow}
	if c.opts.Policy != nil {
		d = c.opts.Policy.Check(policy.Call{
			Tool: tool, Server: server, Args: args,
			Caller: cc.Caller, Task: cc.Task, Taint: cc.Taint, TaintSource: cc.TaintSource, DestPinned: cc.DestPinned,
		})
	}
	// A hold the host asks for only adds to the policy: an allowed call
	// waits for approval, and a blocked one stays blocked.
	if cc.Hold != "" && d.Action == policy.Allow {
		d = policy.Decision{Action: policy.RequireApproval, Rule: HoldRule, Reason: cc.Hold, Would: d.Would}
	}
	c.noteDecision(ctx, tool, d)
	switch {
	case c.needsApproval(d):
		return c.askApproval(ctx, tool, server, forward, d, cc)
	case d.Blocked():
		return blockedError(tool, d)
	}
	return nil
}

// CopyValue deep-copies a decoded JSON value.
func CopyValue(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[k] = CopyValue(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = CopyValue(x)
		}
		return out
	default:
		return v
	}
}
