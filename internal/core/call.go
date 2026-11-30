package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/blashkar/portcullis/internal/approval"
	"github.com/blashkar/portcullis/internal/policy"
)

// CodePolicyBlocked is the JSON-RPC error code for a tool call the policy
// stopped. The error's data says which rule and why.
const CodePolicyBlocked = -32030

// JSON-RPC's own error codes.
const (
	CodeInvalidRequest = -32600
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// Error is a JSON-RPC error for the client. A host converts it to its MCP
// library's error type.
type Error struct {
	Code    int64
	Message string
	Data    json.RawMessage
}

func (e *Error) Error() string { return e.Message }

// Approver asks a person whether a tool call may go ahead. *approval.Broker
// implements it.
type Approver interface {
	Ask(ctx context.Context, req approval.Request) approval.Outcome
	Timeout() time.Duration
}

// askApproval holds a call the policy wants approved until a person decides.
// It returns nil if the call may go ahead.
func (c *Core) askApproval(ctx context.Context, tool, upstream string, args json.RawMessage, d policy.Decision, cc CallContext) error {
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	c.log.Warn("waiting for approval", "tool", tool, "rule", d.Rule)
	req := approval.Request{
		Tool: tool, Server: upstream, Args: args, Rule: d.Rule, Reason: d.Reason,
		Caller: cc.Caller, Task: cc.Task, Taint: taintName(cc.Taint), TaintSource: cc.TaintSource,
		DestPinned: cc.DestPinned, Hold: cc.Hold, CallID: cc.ID,
	}
	var o approval.Outcome
	var by string
	if a, ok := c.opts.Approver.(interface {
		AskBy(context.Context, approval.Request) (approval.Outcome, string)
	}); ok {
		o, by = a.AskBy(ctx, req)
	} else {
		o = c.opts.Approver.Ask(ctx, req)
	}
	if n := NoteFrom(ctx); n != nil {
		n.Approval, n.ApprovalBy = o, by
	}
	if o == approval.Approved {
		c.log.Info("call approved", "tool", tool, "rule", d.Rule)
		return nil
	}
	c.log.Warn("call not approved", "tool", tool, "rule", d.Rule, "outcome", o)
	return approvalError(tool, d, o, c.opts.Approver.Timeout())
}

// ApprovalReason says what happened to a call that needed approval, for the
// audit log.
func ApprovalReason(o approval.Outcome) string {
	switch o {
	case approval.Approved:
		return "approved in the dashboard"
	case approval.Denied:
		return "denied in the dashboard"
	case approval.Expired:
		return "nobody answered in time"
	case approval.Cancelled:
		return "the client cancelled the call while it waited"
	case approval.Refused:
		return "too many calls were already waiting for approval"
	}
	return o.String()
}

func approvalError(tool string, d policy.Decision, o approval.Outcome, timeout time.Duration) error {
	rule := "the default policy"
	if d.Rule != "" {
		rule = "rule " + strconv.Quote(d.Rule)
	}
	var msg string
	switch o {
	case approval.Denied:
		msg = fmt.Sprintf("portcullis: a person denied %s (%s)", tool, rule)
	case approval.Expired:
		msg = fmt.Sprintf("portcullis: %s needs a person's approval (%s), and nobody answered within %v", tool, rule, timeout)
	default:
		msg = fmt.Sprintf("portcullis: %s needs a person's approval (%s): %s", tool, rule, ApprovalReason(o))
	}
	data, _ := json.Marshal(map[string]string{"decision": d.Outcome(), "rule": d.Rule, "reason": d.Reason, "approval": o.String()})
	return &Error{Code: CodePolicyBlocked, Message: msg, Data: data}
}

// decodeArgs decodes a tool call's arguments for the policy to check, and
// encodes them again for the upstream. Forwarding the re-encoded arguments
// means the server gets exactly what the policy saw: if the client sent a
// key twice, say, the server can't read the copy the policy didn't.
func decodeArgs(raw json.RawMessage) (map[string]any, json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return map[string]any{}, nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep large integers exact
	var args map[string]any
	if err := dec.Decode(&args); err != nil || args == nil {
		return nil, nil, errors.New("tool arguments must be a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("tool arguments must be a single JSON object")
	}
	forward, err := encodeArgs(args)
	if err != nil {
		return nil, nil, err
	}
	return celValue(args).(map[string]any), forward, nil
}

// encodeArgs encodes arguments to forward.
func encodeArgs(args map[string]any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(args); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// invalidParams is the error for arguments that can't be decoded.
func invalidParams(err error) error {
	return &Error{Code: CodeInvalidParams, Message: err.Error()}
}

// DecodeArgs is decodeArgs, for the gateway's tests and fuzzing.
func DecodeArgs(raw json.RawMessage) (map[string]any, json.RawMessage, error) {
	return decodeArgs(raw)
}

// PolicyArgs decodes a tool call's arguments as the gateway does before the
// policy checks them, for checking recorded calls again.
func PolicyArgs(raw json.RawMessage) (map[string]any, error) {
	args, _, err := decodeArgs(raw)
	return args, err
}

// celValue turns the json.Numbers in a decoded value into int64 or float64,
// which CEL understands.
func celValue(v any) any {
	switch v := v.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i
		}
		f, _ := v.Float64()
		return f
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[k] = celValue(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = celValue(x)
		}
		return out
	default:
		return v
	}
}

// blockedError is the error a blocked call gets.
func blockedError(tool string, d policy.Decision) error {
	rule := "the default policy"
	if d.Rule != "" {
		rule = "rule " + strconv.Quote(d.Rule)
	}
	var msg string
	switch {
	case d.RateLimited:
		msg = fmt.Sprintf("portcullis: %s is rate limited (%s): %s", tool, rule, d.Reason)
	case d.Action == policy.RequireApproval:
		msg = fmt.Sprintf("portcullis: %s needs a person's approval (%s), and no approver is configured", tool, rule)
	default:
		msg = fmt.Sprintf("portcullis: the policy does not allow %s (%s)", tool, rule)
		if d.Reason != "" && d.Reason != "no rule matched" {
			msg += ": " + d.Reason
		}
	}
	data, _ := json.Marshal(map[string]string{"decision": d.Outcome(), "rule": d.Rule, "reason": d.Reason})
	return &Error{Code: CodePolicyBlocked, Message: msg, Data: data}
}

func (c *Core) noteDecision(ctx context.Context, tool string, d policy.Decision) {
	if n := NoteFrom(ctx); n != nil {
		n.Decision = &d
	}
	attrs := []any{"tool", tool, "decision", d.Outcome(), "rule", d.Rule, "reason", d.Reason}
	if d.Blocked() && !c.needsApproval(d) {
		c.log.Warn("call blocked by policy", attrs...)
	}
	if w := d.Would; w != nil {
		c.log.Warn("log_only policy would decide differently", "tool", tool, "decision", d.Outcome(), "would", w.Outcome(), "rule", w.Rule, "reason", w.Reason)
	}
}

// needsApproval reports whether a call waits for a person's decision.
func (c *Core) needsApproval(d policy.Decision) bool {
	return d.Action == policy.RequireApproval && !d.RateLimited && c.opts.Approver != nil
}

// taintName names a taint for people; "" if nobody said.
func taintName(t policy.Taint) string {
	switch t {
	case policy.TaintClean:
		return "clean"
	case policy.TaintTainted:
		return "tainted"
	}
	return ""
}
