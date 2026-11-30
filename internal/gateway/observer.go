package gateway

import (
	"github.com/blashkar/portcullis/internal/audit"
	"github.com/blashkar/portcullis/internal/core"
)

// Observer is told about each event as it happens, with details the audit
// log keeps only as text.
type Observer interface {
	Observe(e audit.Event, d Details)
}

// Details are what the gateway did to a message, beyond its audit event.
type Details struct {
	// Redacted counts the secrets redacted from it, by kind.
	Redacted map[string]int
	// Injection is true when the injection checks judged it a prompt
	// injection; Suspicious when they noticed something but didn't.
	Injection, Suspicious bool
	// Approval is how a call that needed a person's approval ended:
	// approved, denied, expired, cancelled or refused; "" if it didn't need one.
	Approval string
	// Withheld is true when the result was withheld as an injection.
	Withheld bool
}

func details(n *core.Note) Details {
	var d Details
	if len(n.Redacted) > 0 {
		d.Redacted = map[string]int{}
		for kind, secrets := range n.Redacted {
			d.Redacted[kind] = len(secrets)
		}
	}
	d.Injection = n.Injected
	d.Suspicious = n.Injection != "" && !n.Injected
	d.Withheld = n.Withheld
	if n.Approval != 0 {
		d.Approval = n.Approval.String()
	}
	return d
}
