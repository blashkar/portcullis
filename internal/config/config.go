// Package config loads the portcullis serve configuration: which upstream
// MCP servers to run, where to keep the audit log, the policy that decides
// which tool calls may go ahead, and the checks on what servers send back.
//
//	servers:
//	  fs:
//	    command: [sandbox/run.sh, filesystem]
//	  git:
//	    command: [sandbox/run.sh, git]
//	audit:
//	  path: portcullis.db
//	policy:
//	  rules:
//	    - tool: git__git_reset
//	      action: deny
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/blashkar/portcullis/internal/glob"
	"github.com/blashkar/portcullis/internal/pin"
	"github.com/blashkar/portcullis/internal/policy"
	"github.com/blashkar/portcullis/internal/redact"
)

// Separator joins a server's name and one of its tool or prompt names:
// fs__read_file. Server names can't contain it, so the first occurrence
// always marks the end of the server name.
const Separator = "__"

// DefaultAuditPath is the audit database, relative to the config file.
const DefaultAuditPath = "portcullis.db"

// DefaultPinsPath is the pin file, relative to the config file.
const DefaultPinsPath = "portcullis.pins.json"

// DefaultMaxPayload caps how much of each message's params and result is
// stored in the audit log.
const DefaultMaxPayload = 64 << 10

// Config is a parsed configuration file.
type Config struct {
	Servers map[string]Server `yaml:"servers"`
	Audit   Audit             `yaml:"audit"`
	// Engine is the checks: the policy, pinning, scanning, redaction and
	// the injection checks. The engine package reads only these sections.
	Engine `yaml:",inline"`
	// Dashboard is the local web page where calls are approved.
	Dashboard Dashboard `yaml:"dashboard"`
	// Metrics serves Prometheus metrics.
	Metrics Metrics `yaml:"metrics"`

	// Dir is the directory of the config file. Relative paths in the config
	// are resolved against it, so a client can start portcullis from anywhere.
	Dir string `yaml:"-"`
}

// Engine is the sections of the config that configure the checks.
type Engine struct {
	// Policy decides which tool calls may go ahead; see package policy.
	Policy policy.Spec `yaml:"policy"`
	Pins   Pins        `yaml:"pins"`
	Scan   Scan        `yaml:"scan"`
	Redact Redact      `yaml:"redact"`
	Inject Inject      `yaml:"inject"`
}

// Server is one upstream MCP server, started as a child process.
type Server struct {
	// Command is the program and its arguments. A program path containing a
	// slash is relative to the config file; a bare name is looked up in PATH.
	Command []string `yaml:"command"`
	// Unsandboxed lets the server run without the Docker sandbox, directly
	// on this machine with the access of the user running portcullis.
	// Without it, serve refuses to start a server whose command isn't
	// sandbox/run.sh.
	Unsandboxed bool `yaml:"unsandboxed"`
}

// Sandboxed reports whether a server's command starts it in portcullis's
// Docker sandbox, sandbox/run.sh. It goes by the command, not the
// container: it catches a server added without the sandbox, not a script
// that only pretends to be run.sh.
func Sandboxed(cmd []string) bool {
	if len(cmd) == 0 {
		return false
	}
	p := filepath.ToSlash(cmd[0])
	return filepath.Base(p) == "run.sh" && filepath.Base(filepath.Dir(p)) == "sandbox"
}

// CheckSandbox returns an error naming every server that would run outside
// the sandbox without being marked unsandboxed.
func (c *Config) CheckSandbox() error {
	var errs []error
	for _, name := range c.ServerNames() {
		s := c.Servers[name]
		if !s.Unsandboxed && !Sandboxed(s.Command) {
			errs = append(errs, fmt.Errorf("server %s (%s) doesn't run in the sandbox: start it with sandbox/run.sh, "+
				"or, if it must run directly on this machine with your access, set unsandboxed: true on it", name, strings.Join(s.Command, " ")))
		}
	}
	return errors.Join(errs...)
}

// Audit configures the audit log.
type Audit struct {
	// Path is the SQLite database; "" means DefaultAuditPath.
	Path string `yaml:"path"`
	// Disabled turns the audit log off.
	Disabled bool `yaml:"disabled"`
	// MaxPayload caps the stored params and result of each message, in
	// bytes; 0 means DefaultMaxPayload.
	MaxPayload int `yaml:"max_payload"`
	// Retention is how long events are kept, as a number of days ("90d")
	// or a Go duration ("720h"); "" means DefaultRetention, and "0" keeps
	// them forever.
	Retention string `yaml:"retention"`
	// OnFailure is what happens when the audit log can't be written: "log"
	// (the default) logs the error and lets calls go ahead; "block"
	// refuses calls until a write succeeds again.
	OnFailure string `yaml:"on_failure"`
}

// DefaultRetention is how long the audit log keeps events by default.
const DefaultRetention = 90 * 24 * time.Hour

// Pins configures pinning: holding back a tool, prompt or resource whose
// definition changed since it was approved.
type Pins struct {
	// Path is the pin file; "" means DefaultPinsPath.
	Path     string `yaml:"path"`
	Disabled bool   `yaml:"disabled"`
	// NewTools is what happens to a tool, prompt or resource seen for the
	// first time: "hold-after-first" (the default) pins what a server offers
	// on its first run and holds what it adds later until approved; "pin"
	// trusts and pins each one; "hold" holds each one until approved.
	NewTools string `yaml:"new_tools"`
}

// Scan configures the tool-poisoning scanner.
type Scan struct {
	// Tools is what happens to a tool, prompt or resource whose definition
	// has a high-severity finding: "hide" (the default), "log", or "off" to
	// skip scanning.
	Tools string `yaml:"tools"`
	// Ignore lists patterns not to scan, for ones you have reviewed: tool
	// names, prompt:<name>, resource@<server>:<uri>, or resource:<uri>
	// for a URI from any server.
	Ignore []string `yaml:"ignore"`
}

// Redact configures secret redaction in what servers send back.
type Redact struct {
	Disabled bool `yaml:"disabled"`
	// Patterns are extra secrets to redact, after the built-in ones.
	Patterns []RedactPattern `yaml:"patterns"`
}

// Inject configures prompt-injection checks on tool results and resources.
type Inject struct {
	// Action is what happens to a result that looks like an injection:
	// "warn" (the default) puts a warning before it, "block" withholds it,
	// "log" only records it, and "off" skips the checks.
	Action string `yaml:"action"`
	Guard  Guard  `yaml:"guard"`
}

// Guard configures the guard model: a local model, through Ollama, that
// judges text the patterns don't catch.
type Guard struct {
	Enabled bool `yaml:"enabled"`
	// Model defaults to inject.DefaultModel.
	Model string `yaml:"model"`
	// Host is Ollama's URL; "" means OLLAMA_HOST, or localhost.
	Host string `yaml:"host"`
	// Check is "all" (the default) to ask about every result, or
	// "suspicious" to ask only about results a pattern noticed.
	Check   string        `yaml:"check"`
	Timeout time.Duration `yaml:"timeout"`
}

// Dashboard configures the local web dashboard: calls waiting for a
// person's approval, tools held back, and live activity.
type Dashboard struct {
	// Enabled turns it on. Without it, calls a rule says need approval are
	// blocked.
	Enabled bool `yaml:"enabled"`
	// Addr is where it listens; "" means DefaultDashboardAddr. Only loopback
	// addresses are allowed: it can approve tool calls.
	Addr string `yaml:"addr"`
	// ApprovalTimeout is how long a call waits for a decision before it is
	// denied; 0 means two minutes.
	ApprovalTimeout time.Duration `yaml:"approval_timeout"`
}

// Metrics configures the Prometheus metrics endpoint.
type Metrics struct {
	Enabled bool `yaml:"enabled"`
	// Addr is where /metrics is served; "" means DefaultMetricsAddr. Only
	// loopback addresses are allowed: tool names and counts say what an
	// agent is doing.
	Addr string `yaml:"addr"`
}

// DefaultMetricsAddr is where metrics are served by default.
const DefaultMetricsAddr = "127.0.0.1:9464"

// DefaultDashboardAddr is where the dashboard listens by default.
const DefaultDashboardAddr = "127.0.0.1:7878"

// DashboardURLFile holds the running dashboard's URL, token included,
// relative to the config file. "portcullis dashboard" reads it.
const DashboardURLFile = "portcullis.dashboard"

// RedactPattern is a custom secret format. A group named "secret" limits
// the redaction to that part of the match.
type RedactPattern struct {
	Name  string `yaml:"name"`
	Regex string `yaml:"regex"`
}

var serverName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// ValidServerName reports whether name can name a server: lowercase
// letters, digits and single hyphens, so it can't contain Separator.
func ValidServerName(name string) bool {
	return serverName.MatchString(name) && !strings.Contains(name, "--")
}

// Load reads and validates the config file at path.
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

// LoadPolicy reads just the policy section of a config file, such as a new
// policy to try out with "portcullis replay". The file needs no servers,
// but a full config file works too.
func LoadPolicy(path string) (*policy.Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	p, err := cfg.CompilePolicy()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if p == nil {
		return nil, fmt.Errorf("%s has no policy section", path)
	}
	return p, nil
}

// Parse decodes and validates a config. dir is the directory relative paths
// are resolved against.
func Parse(data []byte, dir string) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true) // a misspelled key is an error, not silently ignored
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	cfg.Dir = dir
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) validate() error {
	if len(c.Servers) == 0 {
		return errors.New("no servers configured")
	}
	var errs []error
	for _, name := range c.ServerNames() {
		s := c.Servers[name]
		switch {
		case !ValidServerName(name):
			errs = append(errs, fmt.Errorf("server %q: names use lowercase letters, digits and single hyphens", name))
		case len(s.Command) == 0 || s.Command[0] == "":
			errs = append(errs, fmt.Errorf("server %q: command is empty", name))
		}
	}
	if c.Audit.MaxPayload < 0 {
		errs = append(errs, errors.New("audit.max_payload can't be negative"))
	}
	if _, err := parseRetention(c.Audit.Retention); err != nil {
		errs = append(errs, err)
	}
	switch c.Audit.OnFailure {
	case "", "log":
	case "block":
		if c.Audit.Disabled {
			errs = append(errs, errors.New("audit.on_failure is block, but the audit log is disabled"))
		}
	default:
		errs = append(errs, fmt.Errorf("audit.on_failure must be log or block, not %q", c.Audit.OnFailure))
	}
	if err := c.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := checkLoopback(c.DashboardAddr(), "the dashboard can approve tool calls"); err != nil {
		errs = append(errs, fmt.Errorf("dashboard.addr: %w", err))
	}
	if err := checkLoopback(c.MetricsAddr(), "metrics say which tools an agent calls"); err != nil {
		errs = append(errs, fmt.Errorf("metrics.addr: %w", err))
	}
	if c.Dashboard.ApprovalTimeout < 0 {
		errs = append(errs, errors.New("dashboard.approval_timeout can't be negative"))
	}
	return errors.Join(errs...)
}

// Validate checks the engine's sections.
func (e *Engine) Validate() error {
	var errs []error
	if _, err := e.CompilePolicy(); err != nil {
		errs = append(errs, err)
	}
	switch e.Pins.NewTools {
	case "", "hold-after-first", "pin", "hold":
	default:
		errs = append(errs, fmt.Errorf("pins.new_tools must be hold-after-first, pin or hold, not %q", e.Pins.NewTools))
	}
	switch e.Scan.Tools {
	case "", "hide", "log", "off":
	default:
		errs = append(errs, fmt.Errorf("scan.tools must be hide, log or off, not %q", e.Scan.Tools))
	}
	if _, err := glob.Compile(e.Scan.Ignore); err != nil {
		errs = append(errs, fmt.Errorf("scan.ignore: %w", err))
	}
	if _, err := e.Redactor(); err != nil {
		errs = append(errs, err)
	}
	switch e.Inject.Action {
	case "", "warn", "block", "log", "off":
	default:
		errs = append(errs, fmt.Errorf("inject.action must be warn, block, log or off, not %q", e.Inject.Action))
	}
	switch e.Inject.Guard.Check {
	case "", "all", "suspicious":
	default:
		errs = append(errs, fmt.Errorf("inject.guard.check must be all or suspicious, not %q", e.Inject.Guard.Check))
	}
	if e.Inject.Guard.Timeout < 0 {
		errs = append(errs, errors.New("inject.guard.timeout can't be negative"))
	}
	return errors.Join(errs...)
}

// checkLoopback checks that addr is a host and port on this machine only;
// why says what makes that matter.
func checkLoopback(addr, why string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("bad port %q", port)
	}
	if host == "localhost" {
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("%s isn't a loopback address such as 127.0.0.1; %s, so it must not be reachable from other machines", host, why)
}

// MetricsAddr returns where metrics are served.
func (c *Config) MetricsAddr() string {
	if c.Metrics.Addr == "" {
		return DefaultMetricsAddr
	}
	return c.Metrics.Addr
}

// DashboardAddr returns where the dashboard listens.
func (c *Config) DashboardAddr() string {
	if c.Dashboard.Addr == "" {
		return DefaultDashboardAddr
	}
	return c.Dashboard.Addr
}

// DashboardURLPath returns the file that holds the running dashboard's URL.
func (c *Config) DashboardURLPath() string {
	return c.resolve("", DashboardURLFile)
}

// PinsPath returns the pin file's path, or "" if pinning is off.
func (c *Config) PinsPath() string {
	if c.Pins.Disabled {
		return ""
	}
	return c.resolve(c.Pins.Path, DefaultPinsPath)
}

// NewTools returns what happens to definitions seen for the first time.
func (e *Engine) NewTools() pin.NewMode {
	switch e.Pins.NewTools {
	case "pin":
		return pin.TrustNew
	case "hold":
		return pin.HoldNew
	}
	return pin.HoldAfterFirst
}

// ScanIgnore returns the compiled scan.ignore patterns.
func (e *Engine) ScanIgnore() glob.Patterns {
	p, _ := glob.Compile(e.Scan.Ignore) // checked by validate
	return p
}

// Redactor returns the redactor, or nil if redaction is off.
func (e *Engine) Redactor() (*redact.Redactor, error) {
	if e.Redact.Disabled {
		return nil, nil
	}
	var extra []redact.Rule
	for i, p := range e.Redact.Patterns {
		if p.Name == "" {
			return nil, fmt.Errorf("redact.patterns[%d]: no name", i)
		}
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return nil, fmt.Errorf("redact.patterns[%d] (%s): %w", i, p.Name, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("redact.patterns[%d] (%s): the pattern matches empty text", i, p.Name)
		}
		extra = append(extra, redact.Rule{Name: p.Name, Pattern: re})
	}
	return redact.New(extra...), nil
}

// CompilePolicy compiles the policy section. It returns nil, which allows
// every call, if the config has no policy.
func (e *Engine) CompilePolicy() (*policy.Policy, error) {
	if e.Policy.Default == "" && !e.Policy.LogOnly && len(e.Policy.Rules) == 0 {
		return nil, nil
	}
	return policy.Compile(e.Policy)
}

// ServerNames returns the server names in sorted order.
func (c *Config) ServerNames() []string {
	names := make([]string, 0, len(c.Servers))
	for name := range c.Servers {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// CommandFor returns the server's command with its program path resolved.
func (c *Config) CommandFor(name string) []string {
	cmd := slices.Clone(c.Servers[name].Command)
	if strings.Contains(cmd[0], "/") && !filepath.IsAbs(cmd[0]) {
		cmd[0] = filepath.Join(c.Dir, cmd[0])
	}
	return cmd
}

// AuditPath returns the audit database's path, or "" if auditing is off.
func (c *Config) AuditPath() string {
	if c.Audit.Disabled {
		return ""
	}
	return c.resolve(c.Audit.Path, DefaultAuditPath)
}

// resolve returns p, or def if p is empty, relative to the config's directory.
func (c *Config) resolve(p, def string) string {
	if p == "" {
		p = def
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(c.Dir, p)
	}
	return p
}

// Retention returns how long the audit log keeps events; 0 means forever.
func (c *Config) Retention() time.Duration {
	d, _ := parseRetention(c.Audit.Retention)
	return d
}

func parseRetention(s string) (time.Duration, error) {
	switch s {
	case "":
		return DefaultRetention, nil
	case "0":
		return 0, nil
	}
	var d time.Duration
	var err error
	if days, ok := strings.CutSuffix(s, "d"); ok {
		var n int
		if n, err = strconv.Atoi(days); err == nil {
			if n > 100*365 {
				return 0, fmt.Errorf("audit.retention %q is too long; use 0 to keep events forever", s)
			}
			d = time.Duration(n) * 24 * time.Hour
		}
	} else {
		d, err = time.ParseDuration(s)
	}
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("audit.retention must be a number of days such as 90d, a duration such as 720h, or 0 to keep events forever, not %q", s)
	}
	return d, nil
}

// MaxPayload returns the audit payload cap in bytes.
func (c *Config) MaxPayload() int {
	if c.Audit.MaxPayload == 0 {
		return DefaultMaxPayload
	}
	return c.Audit.MaxPayload
}
