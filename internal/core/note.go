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
	// Unredacted counts secrets found in the readable stretches of binary
	// data too unreadable to rewrite, and left there.
	Unredacted redact.Counts
	// Injection summarizes what the injection checks found, if anything,
	// and Injected is whether they judged it an injection.
	Injection string
	Injected  bool
	// GuardSkipped is set when the guard model was to be asked but
	// couldn't answer, so the patterns alone judged the text.
	GuardSkipped bool
	// GuardPartial is set when the guard model judged only part of a text
	// too long to check whole.
	GuardPartial bool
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

// The findings that say the guard model didn't judge all of a text. They
// mark a gap in coverage, not something found in the text.
const (
	FindingGuardSkipped = "guard: skipped (unavailable)"
	FindingGuardPartial = "guard: partial (checked only part of the text)"
)

// FindingUnredacted starts the finding for secrets left in binary data,
// followed by their kinds, never the secrets.
const FindingUnredacted = "secret in binary data, not redacted: "

// UnredactedFinding returns the finding for secrets left in binary data,
// or "" if there were none.
func UnredactedFinding(n *Note) string {
	if len(n.Unredacted) == 0 {
		return ""
	}
	return FindingUnredacted + n.Unredacted.String()
}

// GuardFindings returns the findings for gaps in the guard's coverage.
func GuardFindings(n *Note) []string {
	var out []string
	if n.GuardSkipped {
		out = append(out, FindingGuardSkipped)
	}
	if n.GuardPartial {
		out = append(out, FindingGuardPartial)
	}
	return out
}
