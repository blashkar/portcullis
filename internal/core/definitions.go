package core

import (
	"github.com/blashkar/portcullis/internal/glob"
	"github.com/blashkar/portcullis/internal/pin"
	"github.com/blashkar/portcullis/internal/scan"
)

// CodeToolHeld is the JSON-RPC error code for a call to a tool portcullis
// is holding back: one whose definition changed, that hasn't been approved,
// or that looks poisoned.
const CodeToolHeld = -32031

// ScanOptions configure the tool-poisoning scanner.
type ScanOptions struct {
	Enabled bool
	// Hide holds back tools with a high-severity finding; otherwise
	// findings are only logged and recorded.
	Hide bool
	// Ignore lists tools that aren't scanned.
	Ignore glob.Patterns
}

// DefinitionCheck is the outcome of checking one tool's, prompt's or
// resource's definition.
type DefinitionCheck struct {
	Status   pin.Status // 0 without pinning
	Findings []scan.Finding
	Held     string // why it is held back; "" if it's offered
}

// Offering is a tool, prompt or resource a server offers, to check.
type Offering struct {
	Def  pin.Definition        // as the client will see it
	Scan func() []scan.Finding // the scanner's findings
}

// Check pins and scans what a server offers, keyed by pin key, and says
// which of it to hold back. report, if not nil, is told each outcome.
// firstRun is whether this is the server's first run, which
// HoldAfterFirst pins.
func (c *Core) Check(server string, firstRun bool, offered map[string]Offering, report func(key string, def pin.Definition, tc DefinitionCheck)) (map[string]DefinitionCheck, error) {
	out := make(map[string]DefinitionCheck, len(offered))
	var statuses map[string]pin.Status
	if c.opts.Pins != nil {
		defs := make(map[string]pin.Definition, len(offered))
		for key, o := range offered {
			defs[key] = o.Def
		}
		var err error
		if statuses, err = c.opts.Pins.Check(server, firstRun, defs); err != nil {
			return nil, err
		}
	}
	sc := c.opts.Scan
	for key, o := range offered {
		tc := DefinitionCheck{Status: statuses[key]}
		// A resource's key names its server; patterns written for the
		// key it had before, resource:<uri>, still apply to it.
		ignored := sc.Ignore.Match(key) || pin.LegacyKey(key) != "" && sc.Ignore.Match(pin.LegacyKey(key))
		if sc.Enabled && !ignored {
			tc.Findings = o.Scan()
		}
		review := "review it with `portcullis pin list` and `portcullis pin diff`, which prints the command that approves it"
		if arg, ok := pin.ShellArg(key); ok {
			review = "review it with `portcullis pin diff " + arg + "`, which prints the command that approves it"
		}
		switch {
		case tc.Status == pin.Changed:
			tc.Held = "its definition changed since it was approved; " + review
		case tc.Status == pin.New:
			tc.Held = "it is new and hasn't been approved; " + review
		case sc.Hide && scan.Max(tc.Findings) == scan.High:
			tc.Held = "its definition looks like tool poisoning (" + FirstHigh(tc.Findings).String() + "); if you trust it, add it to scan.ignore in the config"
		}
		if report != nil {
			report(key, o.Def, tc)
		}
		out[key] = tc
	}
	return out, nil
}

// FirstHigh returns the first high-severity finding.
func FirstHigh(fs []scan.Finding) scan.Finding {
	for _, f := range fs {
		if f.Severity == scan.High {
			return f
		}
	}
	return scan.Finding{}
}
