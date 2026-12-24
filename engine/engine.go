// Package engine runs portcullis's checks inside another program, such as
// a gateway that already speaks MCP: the policy and approvals for a tool
// call, pinning and scanning tool definitions, and redacting and checking
// tool results for prompt injection.
//
// It is the same code the portcullis binary runs. An Engine works on
// values the host has already decoded, and returns everything it decided
// as values: the host forwards what the engine returns, and records the
// decisions in its own audit log.
//
// The API is v0: a minor version may change it.
package engine

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/blashkar/portcullis/internal/config"
	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/inject"
	"github.com/blashkar/portcullis/internal/ollama"
	"github.com/blashkar/portcullis/internal/pin"
	"github.com/blashkar/portcullis/internal/policy"
)

// Config is a validated engine configuration: the policy, pins, scan,
// redact and inject sections of a portcullis config file. Make one with
// Load or Parse.
type Config struct {
	c   config.Engine
	dir string
}

// Load reads and validates the engine config at path. Relative paths in it
// are resolved against its directory.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data, dir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes and validates an engine config. dir is the directory
// relative paths are resolved against. Keys outside the engine's sections,
// such as servers or dashboard, are refused rather than ignored.
func Parse(data []byte, dir string) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c config.Engine
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) { // empty: every section has a default
		if strings.Contains(err.Error(), "not found in type") {
			return nil, fmt.Errorf("%w (an engine config has only the policy, pins, scan, redact and inject sections)", err)
		}
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &Config{c: c, dir: dir}, nil
}

// ApprovalRules returns the names of the policy's enforced rules that ask
// for a person's approval, in order, as New would compile them. log_only
// rules, and a log_only policy, are left out: they never hold a call. A
// call the host holds with Call.Hold isn't a rule and isn't listed.
func (c *Config) ApprovalRules() []string {
	pol, err := c.c.CompilePolicy()
	if err != nil { // Parse compiled it already
		return nil
	}
	return pol.ApprovalRules()
}

// Options configure an Engine beyond its Config.
type Options struct {
	// Approver is asked about calls a rule says need approval. Without
	// one, those calls are denied.
	Approver Approver
	// Pins replaces the config's pin file, such as with ReadOnlyPins.
	Pins *Pins
	// Logger gets the engine's logs; nil discards them.
	Logger *slog.Logger
	// PinPoll is how often the pin file is checked for changes; 0 means
	// DefaultPinPoll, and a negative value turns the watching off.
	PinPoll time.Duration
	// OnPinsChanged is called when the pin file changes, so the host can
	// list tools again and check them with CheckDefinitions.
	OnPinsChanged func()
	// RequireScopedLimits refuses a config with a rate limit that counts
	// every caller together (per: global, or no per), so one caller can't
	// use up another's budget. New fails, naming the rule.
	RequireScopedLimits bool
	// RequireApproverForApprovalRules refuses a config with an enforced
	// require_approval rule when there's no Approver: New fails, naming the
	// rule, rather than every such call being refused at runtime
	// (CodeApprovalUnavailable). log_only rules are ignored, since they
	// don't enforce. A Call.Hold can't be checked at startup: with no
	// Approver, a held call is still refused when it's made.
	RequireApproverForApprovalRules bool
	// UseGuardModel lets the config's inject.guard section turn on the
	// guard model: a local model, through Ollama, asked whether a result
	// tries to steer the AI reading it. Its Ollama is inject.guard.host or,
	// if that's empty, the OLLAMA_HOST environment variable, as for the
	// ollama command, or else localhost. Without it, New refuses a config
	// that enables the guard, so a config can't start sending results to a
	// model by itself. Each Engine has its own guard, with its own cache,
	// at most two requests to Ollama at once, and a 30-second pause after
	// Ollama fails. A result the guard couldn't judge is checked with the
	// patterns alone, and its Decision says so (FindingGuardSkipped).
	UseGuardModel bool
	// AllowRemoteGuard lets the guard's Ollama be on another machine. By
	// default New refuses one whose host isn't localhost or a loopback
	// address, since every result checked is sent to it. Results are
	// redacted before the guard sees them; with redaction off as well, New
	// logs a warning.
	AllowRemoteGuard bool
}

// FindingGuardSkipped is in Decision.Findings when the guard model was to
// be asked about a result but couldn't answer (a timeout, an error, or a
// pause after an earlier failure), so the patterns alone judged it. If
// they found nothing, Taints stays false: a host that wants to fail
// closed can treat a result with this finding as tainted.
const FindingGuardSkipped = core.FindingGuardSkipped

// FindingGuardPartial is in Decision.Findings when the guard model judged
// only part of a result's text, which was too long to check whole. Like
// FindingGuardSkipped it doesn't taint the result by itself.
const FindingGuardPartial = core.FindingGuardPartial

// DefaultPinPoll is how often the pin file is checked for changes.
const DefaultPinPoll = 2 * time.Second

// Engine runs the checks. Its methods are safe for concurrent use.
type Engine struct {
	core *core.Core
	pins *Pins
	log  *slog.Logger
	opts Options

	// enforce is set when CheckDefinitions can hold a tool (pinning, or the
	// scanner hiding poisoned ones): CheckCall then refuses tools the
	// latest listing didn't offer.
	enforce bool

	mu       sync.Mutex
	firstRun map[string]bool     // servers whose first run has been decided
	names    map[string][]string // tool names per server, for the cross-tool scan
	// listed holds each server's latest listing: tool name -> why it is
	// held, or "" if it is offered.
	listed map[string]map[string]string

	stop chan struct{}
	done chan struct{}
	once sync.Once
}

// New returns an Engine. Close it when done.
func New(cfg *Config, opts Options) (*Engine, error) {
	if cfg == nil {
		return nil, errors.New("engine: no config; make one with Load or Parse")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	c := cfg.c
	var guard *inject.Guard
	if g := c.Inject.Guard; g.Enabled && c.Inject.Action != "off" {
		if !opts.UseGuardModel {
			return nil, errors.New("engine: inject.guard is on, but Options.UseGuardModel isn't set; set it to use the guard model, or turn the guard off to check with the patterns")
		}
		client, err := ollama.NewClient(cmp.Or(g.Host, os.Getenv("OLLAMA_HOST")), nil)
		if err != nil {
			return nil, fmt.Errorf("engine: inject.guard.host: %w", err)
		}
		if !client.OnThisMachine() {
			if !opts.AllowRemoteGuard {
				return nil, fmt.Errorf("engine: the guard model's Ollama (%s) isn't on this machine, and every result checked would be sent to it; set Options.AllowRemoteGuard to allow it", client.Host())
			}
			opts.Logger.Warn("the guard model's Ollama isn't on this machine: tool results will be sent to it", "host", client.Host())
			if c.Redact.Disabled {
				opts.Logger.Warn("redaction is off: secrets in tool results will be sent to the guard model's Ollama on another machine", "host", client.Host())
			}
		}
		guard = inject.NewGuard(client, inject.GuardOptions{Model: g.Model, Timeout: g.Timeout})
	}
	if opts.RequireScopedLimits {
		for i, r := range c.Policy.Rules {
			if r.RateLimit != "" && (r.Per == "" || r.Per == "global") {
				name := r.Name
				if name == "" {
					name = fmt.Sprintf("rule %d", i+1)
				}
				return nil, fmt.Errorf("engine: policy rule %q has a rate limit for every caller together; set per: caller or per: task (Options.RequireScopedLimits)", name)
			}
		}
	}
	pol, err := c.CompilePolicy()
	if err != nil {
		return nil, err
	}
	if rule := pol.ApprovalRule(); opts.RequireApproverForApprovalRules && opts.Approver == nil && rule != "" {
		return nil, fmt.Errorf("engine: policy rule %q needs a person's approval, but there is no Approver (Options.RequireApproverForApprovalRules)", rule)
	}
	redactor, err := c.Redactor()
	if err != nil {
		return nil, err
	}
	co := core.Options{Logger: opts.Logger, Policy: pol, Redactor: redactor, KeepWithheld: true}
	switch a := opts.Approver.(type) {
	case nil:
	case *Approvals:
		co.Approver = a.b // the broker itself, so who decided comes back too
	case ApproverBy:
		co.Approver = approverByAdapter{approverAdapter{a}, opts.Logger}
	default:
		co.Approver = approverAdapter{a}
	}
	switch c.Scan.Tools {
	case "", "hide":
		co.Scan = core.ScanOptions{Enabled: true, Hide: true, Ignore: c.ScanIgnore()}
	case "log":
		co.Scan = core.ScanOptions{Enabled: true, Ignore: c.ScanIgnore()}
	}
	if c.Inject.Action != "off" {
		action := core.InjectAction(c.Inject.Action)
		if action == "" {
			action = core.InjectWarn
		}
		co.Inject = core.InjectOptions{Detector: &inject.Detector{Guard: guard, GuardAll: c.Inject.Guard.Check != "suspicious"}, Action: action}
	}
	pins := opts.Pins
	if pins == nil && !c.Pins.Disabled {
		path := c.Pins.Path
		if path == "" {
			path = config.DefaultPinsPath
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(cfg.dir, path)
		}
		pins = filePins(pin.Open(path, c.NewTools()))
	}
	if pins != nil {
		co.Pins = pins.store
	}
	e := &Engine{
		core: core.New(co), pins: pins, log: opts.Logger, opts: opts,
		firstRun: map[string]bool{}, names: map[string][]string{}, listed: map[string]map[string]string{},
		enforce: pins != nil || co.Scan.Hide,
		stop:    make(chan struct{}), done: make(chan struct{}),
	}
	if pins != nil && opts.PinPoll >= 0 {
		go e.watch()
	} else {
		close(e.done)
	}
	return e, nil
}

// Close stops watching the pin file.
func (e *Engine) Close() error {
	e.once.Do(func() { close(e.stop) })
	<-e.done
	return nil
}

// Reload checks the pin file for changes now, and calls OnPinsChanged if
// it changed. With ReadOnlyPins, a file that can't be read or isn't valid
// keeps the definitions approved before, and its error is returned (code
// CodePinReloadFailed).
func (e *Engine) Reload() error {
	if e.pins == nil {
		return nil
	}
	changed, err := e.pins.reload()
	if err != nil {
		e.log.Error("reading the pin file; keeping what was approved before", "code", string(CodePinReloadFailed), "err", err)
		return err
	}
	if changed && e.opts.OnPinsChanged != nil {
		e.opts.OnPinsChanged()
	}
	return nil
}

func (e *Engine) watch() {
	defer close(e.done)
	every := e.opts.PinPoll
	if every == 0 {
		every = DefaultPinPoll
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-e.stop:
			return
		case <-t.C:
			_ = e.Reload()
		}
	}
}

// Call is a tool call.
type Call struct {
	// Server is the server the call goes to.
	Server string
	// Tool is the tool's name as the server lists it, the name
	// CheckDefinitions saw. The policy's rules match it too.
	Tool string
	// Args are the call's arguments, decoded with json.Decoder.UseNumber
	// so numbers stay exact. CheckCall copies them and never changes them;
	// nil means the call has none.
	Args map[string]any

	// What the host says about the call. Every field is optional; the zero
	// value says nothing. Policy rules see them as caller, task, tainted,
	// taint_known, taint_source and dest_pinned. Text fields must be valid
	// UTF-8 with only printable characters (no control, zero-width or
	// direction characters), or the call is refused (CodeInvalidContext).

	// Caller is who calls, such as a SPIFFE ID; at most 256 bytes.
	Caller string
	// Task is the task the call is for; at most 256 bytes.
	Task string
	// Taint says whether the call carries untrusted data. TaintUnknown, the
	// zero value, counts as tainted.
	Taint Taint
	// TaintSource is what tainted it, in TaintSourceFormat: tool:<name> or
	// agent:<name>. A tainted call needs one.
	TaintSource string
	// DestPinned says, per top-level argument, whether its value is a
	// destination the host has pinned as trusted. Names match
	// [a-zA-Z0-9_]{1,64}. A missing argument counts as unpinned.
	DestPinned map[string]bool
	// Hold asks for a person's approval of this call, with this reason (at
	// most 128 bytes), whatever the policy says. It only adds: a call the
	// policy blocks stays blocked, and without an Approver a held call is
	// refused.
	Hold string
	// ID is the host's ID for the call, at most 256 bytes. It is only
	// echoed, in the Decision and the approval request: approvals have
	// their own IDs.
	ID string
}

// Taint is what the host says about the data a call carries.
type Taint int

// Taints.
const (
	TaintUnknown Taint = iota // nobody said: counts as tainted
	TaintClean
	TaintTainted
)

// TaintSourceFormat is the format of Call.TaintSource: tool:<name> for data
// that came from a tool, agent:<name> for data from an agent.
var TaintSourceFormat = regexp.MustCompile(`^(tool|agent):[a-z0-9_-]{1,64}$`)

// maxDestPinned caps the arguments Call.DestPinned names.
const maxDestPinned = 256

var argName = regexp.MustCompile(`^[a-zA-Z0-9_]{1,64}$`)

// validate checks what the host says about a call.
func (c Call) validate() error {
	for _, f := range []struct {
		name, v string
		max     int
	}{{"Caller", c.Caller, 256}, {"Task", c.Task, 256}, {"TaintSource", c.TaintSource, 256}, {"Hold", c.Hold, 128}, {"ID", c.ID, 256}} {
		if err := printable(f.v, f.max); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	switch c.Taint {
	case TaintUnknown, TaintClean, TaintTainted:
	default:
		return fmt.Errorf("Taint: unknown value %d", c.Taint)
	}
	if c.TaintSource != "" && !TaintSourceFormat.MatchString(c.TaintSource) {
		return fmt.Errorf("TaintSource %q isn't tool:<name> or agent:<name>", c.TaintSource)
	}
	if c.Taint == TaintTainted && c.TaintSource == "" {
		return errors.New("a tainted call needs a TaintSource")
	}
	if len(c.DestPinned) > maxDestPinned {
		return fmt.Errorf("DestPinned has more than %d arguments", maxDestPinned)
	}
	for name := range c.DestPinned {
		if !argName.MatchString(name) {
			return fmt.Errorf("DestPinned: %q isn't an argument name", name)
		}
	}
	return nil
}

// printable checks that s is valid UTF-8, at most limit bytes, with only
// printable characters: unicode.IsPrint refuses control characters and
// format ones such as zero-width spaces and direction overrides.
func printable(s string, limit int) error {
	if len(s) > limit {
		return fmt.Errorf("longer than %d bytes", limit)
	}
	if !utf8.ValidString(s) {
		return errors.New("not valid UTF-8")
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("has the unprintable character %U", r)
		}
	}
	return nil
}

func (c Call) coreContext() core.CallContext {
	return core.CallContext{
		Caller: c.Caller, Task: c.Task, Taint: policy.Taint(c.Taint), TaintSource: c.TaintSource,
		DestPinned: c.DestPinned, Hold: c.Hold, ID: c.ID,
	}
}

// CheckCall decides whether a call may go ahead, waiting for the Approver
// if a rule asks for approval. Unless both pinning and scanning are off, a
// call is refused (CodeNotOffered) when the server's latest listing, as
// checked by CheckDefinitions, didn't offer the tool: when it was held,
// wasn't listed, or the server was never listed at all. So check a
// server's tools with CheckDefinitions before calling them, and again
// whenever its list changes. If the Decision is Allowed, send
// Decision.Forward as the call's arguments: it is the encoding of exactly
// what was checked. Otherwise send Decision.Error to the caller instead.
func (e *Engine) CheckCall(ctx context.Context, c Call) Decision {
	if err := c.validate(); err != nil {
		return Decision{
			Code: CodeInvalidContext, Reason: "the call's context isn't valid: " + err.Error(),
			Error: &Error{Code: CodeInvalidRequest, Message: "portcullis: the call's context isn't valid: " + err.Error()},
		}
	}
	if reason, ok := e.offeredReason(c.Server, c.Tool); !ok {
		msg := fmt.Sprintf("portcullis: %s on %s isn't offered: %s", c.Tool, c.Server, reason)
		return c.echo(Decision{Code: CodeNotOffered, Reason: reason, Error: &Error{Code: CodeToolHeld, Message: msg}})
	}
	var n core.Note
	ctx = core.WithNote(ctx, &n)
	start := time.Now()
	forward, err := e.core.CheckArgs(ctx, c.Tool, c.Server, c.Args, c.coreContext())
	d := Decision{Allowed: err == nil, Forward: forward, Caller: c.Caller, Task: c.Task, CallID: c.ID}
	if p := n.Decision; p != nil {
		d.Rule, d.Reason = p.Rule, p.Reason
		if w := p.Would; w != nil {
			d.Would = &Would{Outcome: w.Outcome(), Rule: w.Rule, Reason: w.Reason}
		}
	}
	if n.Approval != 0 {
		d.Approval = &Approval{Outcome: ApprovalOutcome(n.Approval), By: n.ApprovalBy, Waited: time.Since(start)}
		d.Reason = core.ApprovalReason(n.Approval)
	}
	d.Code = callCode(err, n)
	d.Error = rpcError(err)
	d.Args = e.recordArgs(forward)
	// A listing while the call waited for approval may have held the tool:
	// what was approved was a call to the old definition.
	if reason, ok := e.offeredReason(c.Server, c.Tool); d.Allowed && !ok {
		d.Allowed, d.Code, d.Reason = false, CodeNotOffered, reason
		d.Error = &Error{Code: CodeToolHeld, Message: fmt.Sprintf("portcullis: %s on %s isn't offered: %s", c.Tool, c.Server, reason)}
	}
	if !d.Allowed {
		d.Forward = nil
	}
	return d
}

func callCode(err error, n core.Note) Code {
	if n.Approval != 0 {
		return approvalCodes[ApprovalOutcome(n.Approval)]
	}
	p := n.Decision
	switch {
	case err == nil:
		return CodeAllow
	case p == nil:
		return CodeInvalidArgs
	case p.RateLimited:
		return CodeRateLimit
	case p.Action == "require_approval":
		return CodeApprovalUnavailable
	}
	return CodeDeny
}

// maxRecordArgs caps the arguments kept in a Decision for the host's record.
const maxRecordArgs = 64 << 10

// recordArgs returns the arguments as a host should record them: redacted
// and cut to maxRecordArgs.
func (e *Engine) recordArgs(forward json.RawMessage) string {
	return truncate(e.redacted(string(forward)), maxRecordArgs)
}

// redacted returns s with secrets redacted, for text that came from a
// server or client and goes into a Decision or a log.
func (e *Engine) redacted(s string) string {
	if r := e.core.Options().Redactor; r != nil {
		s, _ = r.String(s)
	}
	return s
}

// truncate cuts s to at most n bytes, on a character boundary, marking
// the cut.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…[truncated]"
}

// offeredReason reports whether calls to tool on server may go ahead as far
// as pinning and scanning go, and why not if not.
func (e *Engine) offeredReason(server, tool string) (string, bool) {
	if !e.enforce {
		return "", true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	tools, ok := e.listed[server]
	if !ok {
		return "the server's tools haven't been checked; check them with CheckDefinitions first", false
	}
	reason, ok := tools[tool]
	switch {
	case !ok:
		return "the server's latest listing didn't include it", false
	case reason != "":
		return reason, false
	}
	return "", true
}

// recordListing remembers a server's latest listing, for CheckCall.
func (e *Engine) recordListing(server string, results []DefinitionResult) {
	tools := make(map[string]string, len(results))
	for _, r := range results {
		if !r.Offered {
			reason := r.Reason
			if reason == "" {
				reason = "it is held (" + string(r.Code) + ")"
			}
			tools[r.Name] = reason // held, whatever else is listed under the name
		} else if _, seen := tools[r.Name]; !seen {
			tools[r.Name] = ""
		}
	}
	e.mu.Lock()
	e.listed[server] = tools
	e.mu.Unlock()
}
