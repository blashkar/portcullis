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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/blashkar/portcullis/internal/config"
	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/inject"
	"github.com/blashkar/portcullis/internal/pin"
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
}

// DefaultPinPoll is how often the pin file is checked for changes.
const DefaultPinPoll = 2 * time.Second

// Engine runs the checks. Its methods are safe for concurrent use.
type Engine struct {
	core *core.Core
	pins *Pins
	log  *slog.Logger
	opts Options

	mu       sync.Mutex
	firstRun map[string]bool     // servers whose first run has been decided
	names    map[string][]string // tool names per server, for the cross-tool scan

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
	if c.Inject.Guard.Enabled {
		return nil, errors.New("engine: inject.guard isn't supported in the engine yet; turn it off to check with the patterns")
	}
	pol, err := c.CompilePolicy()
	if err != nil {
		return nil, err
	}
	redactor, err := c.Redactor()
	if err != nil {
		return nil, err
	}
	co := core.Options{Logger: opts.Logger, Policy: pol, Redactor: redactor, KeepWithheld: true}
	if opts.Approver != nil {
		co.Approver = approverAdapter{opts.Approver}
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
		co.Inject = core.InjectOptions{Detector: &inject.Detector{}, Action: action}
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
		firstRun: map[string]bool{}, names: map[string][]string{},
		stop: make(chan struct{}), done: make(chan struct{}),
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
	// Tool is the tool's name as the policy's rules match it.
	Tool string
	// Args are the call's arguments, decoded with json.Decoder.UseNumber
	// so numbers stay exact. CheckCall copies them and never changes them;
	// nil means the call has none.
	Args map[string]any
}

// CheckCall decides whether a call may go ahead, waiting for the Approver
// if a rule asks for approval. If the Decision is Allowed, send
// Decision.Forward as the call's arguments: it is the encoding of exactly
// what was checked. Otherwise send Decision.Error to the caller instead.
func (e *Engine) CheckCall(ctx context.Context, c Call) Decision {
	var n core.Note
	ctx = core.WithNote(ctx, &n)
	start := time.Now()
	forward, err := e.core.CheckArgs(ctx, c.Tool, c.Server, c.Args)
	d := Decision{Allowed: err == nil, Forward: forward}
	if p := n.Decision; p != nil {
		d.Rule, d.Reason = p.Rule, p.Reason
		if w := p.Would; w != nil {
			d.Would = &Would{Outcome: w.Outcome(), Rule: w.Rule, Reason: w.Reason}
		}
	}
	if n.Approval != 0 {
		d.Approval = &Approval{Outcome: ApprovalOutcome(n.Approval), Waited: time.Since(start)}
		d.Reason = core.ApprovalReason(n.Approval)
	}
	d.Code = callCode(err, n)
	d.Error = rpcError(err)
	d.Args = e.recordArgs(forward)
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
	s := string(forward)
	if r := e.core.Options().Redactor; r != nil {
		s, _ = r.String(s)
	}
	return truncate(s, maxRecordArgs)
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
