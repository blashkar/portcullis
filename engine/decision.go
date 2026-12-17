package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/blashkar/portcullis/internal/approval"
	"github.com/blashkar/portcullis/internal/core"
)

// Code says what the engine decided, from a fixed set. Count by Code and
// record Rule and Findings beside it; Reason is text for people.
type Code string

// Codes.
const (
	CodeAllow               Code = "policy.allow"
	CodeDeny                Code = "policy.deny"
	CodeRateLimit           Code = "policy.rate_limit"
	CodeApprovalApproved    Code = "policy.approval_approved"
	CodeApprovalDenied      Code = "policy.approval_denied"
	CodeApprovalExpired     Code = "policy.approval_expired"
	CodeApprovalCancelled   Code = "policy.approval_cancelled"
	CodeApprovalRefused     Code = "policy.approval_refused"
	CodeApprovalUnavailable Code = "policy.approval_unavailable" // a rule needs approval and there's no Approver
	CodeInvalidArgs         Code = "json.invalid_args"
	CodeInvalidContext      Code = "call.invalid_context" // the Call's context isn't valid: refused

	CodeResultClean    Code = "result.clean"
	CodeResultRedacted Code = "result.redacted"
	CodeResultInvalid  Code = "result.invalid" // couldn't be read as a tool result: withheld
	CodeInjectBlocked  Code = "inject.blocked"
	CodeInjectWarned   Code = "inject.warned"
	CodeInjectLogged   Code = "inject.logged"

	CodeDefinitionApproved  Code = "pin.approved"
	CodeDefinitionPinned    Code = "pin.pinned"
	CodeDefinitionNewHeld   Code = "pin.new_held"
	CodeRugPullHold         Code = "pin.rug_pull_hold"
	CodePoisonedHold        Code = "scan.poisoned_hold"
	CodeFlagged             Code = "scan.flagged"
	CodeDefinitionInvalid   Code = "definition.invalid"   // couldn't be read as a tool: held
	CodeDefinitionUnchecked Code = "definition.unchecked" // pinning and scanning are off
	CodePinReloadFailed     Code = "pin.reload_failed"
	CodeNotOffered          Code = "pin.not_offered" // a call to a tool the latest listing didn't offer: refused
)

// Codes returns every Code the engine can return.
func Codes() []Code {
	return []Code{
		CodeAllow, CodeDeny, CodeRateLimit, CodeApprovalApproved, CodeApprovalDenied, CodeApprovalExpired,
		CodeApprovalCancelled, CodeApprovalRefused, CodeApprovalUnavailable, CodeInvalidArgs, CodeInvalidContext,
		CodeResultClean, CodeResultRedacted, CodeResultInvalid, CodeInjectBlocked, CodeInjectWarned, CodeInjectLogged,
		CodeDefinitionApproved, CodeDefinitionPinned, CodeDefinitionNewHeld, CodeRugPullHold, CodePoisonedHold,
		CodeFlagged, CodeDefinitionInvalid, CodeDefinitionUnchecked, CodePinReloadFailed, CodeNotOffered,
	}
}

// Decision is what the engine decided about a call or a result. Everything
// it decided is here: record it from these fields.
type Decision struct {
	Code Code
	// Allowed is true when the call may go ahead, or the result may be
	// sent. A screened result that isn't allowed was withheld: send the
	// value ScreenResult returned, which says so.
	Allowed bool
	// Rule is the policy rule that decided, if one did.
	Rule string
	// Reason is text for people; don't parse it.
	Reason string
	// Findings are what the checks found: redaction kinds and counts (never
	// the secret) and injection findings, with matched text shortened.
	Findings []string
	// Args are the call's arguments as checked, redacted and cut to 64 KiB,
	// for the host's record. Never forward them: forward Forward.
	Args string
	// Forward is what to send as the call's arguments when Allowed: the
	// encoding of exactly what was checked. nil if there are none.
	Forward json.RawMessage
	// Would is what log_only rules would have decided, if that differs.
	Would *Would
	// Approval says how a call that needed approval ended.
	Approval *Approval
	// Error is what the caller gets instead when a call isn't allowed.
	Error *Error
	// Caller, Task and CallID echo the Call's.
	Caller, Task, CallID string
	// Taints is true when ScreenResult or ScreenError found a prompt
	// injection or something suspicious, whatever inject.action is: the
	// host should treat what follows as tainted. The engine never says
	// data is clean.
	Taints bool
	// AuditWithheld is the original that was withheld as an injection,
	// or what a server asked for in a result withheld for asking for more
	// input (inputRequests and requestState), redacted, for the host's
	// audit log. It may hold instructions aimed
	// at a model: never forward it, or show it to one.
	AuditWithheld string
}

// Would is what log_only rules would have decided.
type Would struct {
	Outcome string // allow, deny, require_approval or rate_limit
	Rule    string
	Reason  string
}

// Approval is how a call that needed approval ended.
type Approval struct {
	Outcome ApprovalOutcome
	// By is who decided, as given to Approvals.Decide; "" when nobody did
	// (expired, cancelled or refused) or the Approver isn't Approvals.
	By     string
	Waited time.Duration
}

// Error is a JSON-RPC error for the caller.
type Error struct {
	Code    int64
	Message string
	Data    json.RawMessage
}

func rpcError(err error) *Error {
	if err == nil {
		return nil
	}
	var ce *core.Error
	if errors.As(err, &ce) {
		return &Error{Code: ce.Code, Message: ce.Message, Data: ce.Data}
	}
	return &Error{Code: core.CodeInternalError, Message: err.Error()}
}

// CodePolicyBlocked is the JSON-RPC error code for a call the policy
// stopped, CodeToolHeld for a call to a held tool, and CodeInvalidRequest
// for a call whose context isn't valid.
const (
	CodePolicyBlocked  = core.CodePolicyBlocked
	CodeToolHeld       = core.CodeToolHeld
	CodeInvalidRequest = core.CodeInvalidRequest
)

// ApprovalOutcome is how a request for approval ended.
type ApprovalOutcome int

// Approval outcomes.
const (
	Approved  = ApprovalOutcome(approval.Approved)
	Denied    = ApprovalOutcome(approval.Denied)
	Expired   = ApprovalOutcome(approval.Expired)   // nobody answered in time
	Cancelled = ApprovalOutcome(approval.Cancelled) // the caller gave up
	Refused   = ApprovalOutcome(approval.Refused)   // too many were waiting
)

func (o ApprovalOutcome) String() string { return approval.Outcome(o).String() }

var approvalCodes = map[ApprovalOutcome]Code{
	Approved: CodeApprovalApproved, Denied: CodeApprovalDenied, Expired: CodeApprovalExpired,
	Cancelled: CodeApprovalCancelled, Refused: CodeApprovalRefused,
}

// ApprovalRequest is a call waiting for a person's decision. Show the
// person all of it; none of it is the agent's own explanation.
type ApprovalRequest struct {
	Tool   string
	Server string
	Args   json.RawMessage // exactly what will be sent if it's approved
	Rule   string          // the rule that asked for approval; HoldRule when the host did
	Reason string          // the rule's reason, if it has one

	Caller      string
	Task        string
	Taint       string          // tainted, clean, or "" if nobody said
	TaintSource string          // such as tool:fetch
	DestPinned  map[string]bool // per top-level argument
	Hold        string          // why the host asked for approval
	CallID      string          // the host's ID for the call
}

// Approver asks a person whether a call may go ahead. Ask must return when
// ctx ends, with Cancelled, or after Timeout, with Expired.
type Approver interface {
	Ask(ctx context.Context, r ApprovalRequest) ApprovalOutcome
	Timeout() time.Duration
}

// ApproverBy is an Approver that also says who decided. When
// Options.Approver implements it, the engine calls AskBy instead of Ask,
// and who decided comes back in Decision.Approval.By as AskBy returned it.
// As with Approvals.Decide, who decided must be printable text of at most
// 64 bytes, or empty; otherwise the call is denied, with By empty, and the
// engine logs a warning.
// *Approvals implements it, so an Approver that wraps one, to record each
// request before it waits for instance, can pass who decided on.
type ApproverBy interface {
	Approver
	AskBy(ctx context.Context, r ApprovalRequest) (ApprovalOutcome, string)
}

// HoldRule is the rule named in Decision.Rule and ApprovalRequest.Rule
// when a call is held because the host set Call.Hold.
const HoldRule = core.HoldRule

type approverAdapter struct{ a Approver }

func (a approverAdapter) Ask(ctx context.Context, r approval.Request) approval.Outcome {
	return approval.Outcome(a.a.Ask(ctx, publicRequest(r)))
}

func (a approverAdapter) Timeout() time.Duration { return a.a.Timeout() }

type approverByAdapter struct {
	approverAdapter
	log *slog.Logger
}

func (a approverByAdapter) AskBy(ctx context.Context, r approval.Request) (approval.Outcome, string) {
	o, by := a.a.(ApproverBy).AskBy(ctx, publicRequest(r))
	if err := printable(by, 64); err != nil {
		// The Approver broke its contract, so its decision can't be
		// trusted either.
		a.log.Warn("denying a call: the Approver said who decided in a way the engine refuses", "tool", r.Tool, "err", err)
		return approval.Denied, ""
	}
	return approval.Outcome(o), by
}
