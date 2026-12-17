package core

import (
	"context"

	"github.com/blashkar/portcullis/internal/approval"
	"github.com/blashkar/portcullis/internal/policy"
	"github.com/blashkar/portcullis/internal/redact"
)

// Note collects what was done to a request, for its audit event. A host
// puts one in the context with WithNote; the checks fill it in.
type Note struct {
	Decision *policy.Decision
	Held     string // why the tool is held, if it is
	Redacted redact.Counts
	// Injection summarizes what the injection checks found, if anything,
	// and Injected is whether they judged it an injection.
	Injection string
	Injected  bool
	// GuardSkipped is set when the guard model was to be asked but
	// couldn't answer, so the patterns alone judged the text.
	GuardSkipped bool
	Withheld     bool // the result was withheld as an injection
	// InputRequests is set when a tool result asking for more input was
	// withheld; nothing checks such requests. WithheldText then holds
	// what the server asked, redacted.
	InputRequests bool
	// WithheldText is what was withheld, redacted, for the audit log.
	WithheldText string
	// Approval is how a call that needed a person's approval ended, and
	// ApprovalBy who decided, if the Approver says.
	Approval   approval.Outcome
	ApprovalBy string
}

type noteKey struct{}

// WithNote returns ctx carrying n.
func WithNote(ctx context.Context, n *Note) context.Context {
	return context.WithValue(ctx, noteKey{}, n)
}

// NoteFrom returns the Note in ctx, or nil.
func NoteFrom(ctx context.Context) *Note {
	n, _ := ctx.Value(noteKey{}).(*Note)
	return n
}
