package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"

	"github.com/blashkar/portcullis/internal/approval"
	"github.com/blashkar/portcullis/internal/audit"
	"github.com/blashkar/portcullis/internal/config"
	"github.com/blashkar/portcullis/internal/dashboard"
	"github.com/blashkar/portcullis/internal/gateway"
	"github.com/blashkar/portcullis/internal/inject"
	"github.com/blashkar/portcullis/internal/metrics"
	"github.com/blashkar/portcullis/internal/ollama"
	"github.com/blashkar/portcullis/internal/pin"
)

type serveOptions struct {
	configPath     string
	logFile        string
	logLevel       string
	connectTimeout time.Duration
	grace          time.Duration
}

func newServeCmd() *cobra.Command {
	var opts serveOptions
	cmd := &cobra.Command{
		Use:   "serve [flags]",
		Short: "Serve several MCP servers as one, with an audit log",
		Long: `serve starts every server in the config file and offers them to the client
as a single MCP server on portcullis's stdin and stdout. Each server's tools
and prompts get its name as a prefix (fs__read_file), so names can't
collide, and each call goes to the server it belongs to.

Before a tool call is forwarded, the policy in the config file decides
whether it may go ahead. Tools are pinned and scanned before they are
offered: one whose definition changed since it was approved, or that looks
poisoned, is held back ("portcullis pin" reviews and approves changes).
Secrets in what servers send back are redacted, and results are checked
for prompt injection, optionally with a local guard model through Ollama.
Every message, with the
policy's decision, is logged and recorded in a SQLite audit log, which
"portcullis audit" searches.

With the dashboard on, calls a rule says need approval wait until someone
approves or denies them on a local web page ("portcullis dashboard --open").`,
		Example: `  portcullis serve --config portcullis.yaml
  claude mcp add portcullis -- /home/user/portcullis/bin/portcullis serve --config /home/user/portcullis/portcullis.yaml`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runServe(cmd.Context(), opts)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&opts.configPath, "config", "c", "portcullis.yaml", "config file")
	f.StringVar(&opts.logFile, "log-file", "", "append JSON logs to this file instead of writing text logs to stderr")
	f.StringVar(&opts.logLevel, "log-level", "info", "debug, info, warn or error")
	f.DurationVar(&opts.connectTimeout, "connect-timeout", time.Minute, "how long each server gets to start")
	f.DurationVar(&opts.grace, "shutdown-grace", 5*time.Second, "how long each server gets to exit after its stdin closes, before SIGTERM")
	return cmd
}

func runServe(ctx context.Context, opts serveOptions) error {
	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	// Checked before anything starts: a server outside the sandbox has the
	// user's access to this machine, portcullis's own files included.
	if err := cfg.CheckSandbox(); err != nil {
		return err
	}
	logger, closeLog, err := newLogger(opts.logFile, opts.logLevel)
	if err != nil {
		return err
	}
	defer closeLog()
	sessionID := rand.Text()[:12]
	log := logger.With("session", sessionID)
	names := cfg.ServerNames()

	pol, err := cfg.CompilePolicy()
	if err != nil {
		return err
	}
	redactor, err := cfg.Redactor()
	if err != nil {
		return err
	}
	gwOpts := gateway.Options{Version: version, SessionID: sessionID, Logger: log, Policy: pol, Redactor: redactor}
	// The gateway, once made: the audit queue's writer tells it how writes
	// go, from its own goroutine.
	var auditGW atomic.Pointer[gateway.Gateway]
	if path := cfg.PinsPath(); path != "" {
		gwOpts.Pins = pin.Open(path, cfg.NewTools())
		log.Info("pinning tool definitions", "path", path)
	} else {
		log.Warn("tool pinning is off: changed tool definitions won't be caught")
	}
	switch cfg.Scan.Tools {
	case "", "hide":
		gwOpts.Scan = gateway.ScanOptions{Enabled: true, Hide: true, Ignore: cfg.ScanIgnore()}
	case "log":
		gwOpts.Scan = gateway.ScanOptions{Enabled: true, Ignore: cfg.ScanIgnore()}
	}
	if redactor == nil {
		log.Warn("secret redaction is off")
	}
	if cfg.Inject.Action != "off" {
		gwOpts.Inject = gateway.InjectOptions{
			Detector: &inject.Detector{GuardAll: cfg.Inject.Guard.Check != "suspicious"},
			Action:   gateway.InjectAction(cmp.Or(cfg.Inject.Action, string(gateway.InjectWarn))),
		}
		if g := cfg.Inject.Guard; g.Enabled {
			guard, err := newGuard(ctx, g, log)
			if err != nil {
				return err
			}
			gwOpts.Inject.Detector.Guard = guard
		}
	}
	var auditLog dashboard.AuditLog // for the dashboard's past sessions
	if path := cfg.AuditPath(); path != "" {
		store, err := audit.Open(path, cfg.MaxPayload())
		if err != nil {
			return err
		}
		defer store.Close()
		started := time.Now()
		if err := store.StartSession(ctx, audit.Session{ID: sessionID, Started: started, Version: version, Upstreams: strings.Join(names, ",")}); err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		defer func() {
			if err := store.EndSession(context.WithoutCancel(ctx), sessionID, time.Now()); err != nil {
				log.Error("audit: ending the session", "err", err)
			}
		}()
		// Events are written in the background, off the calls' path. The
		// queue is closed, writing what's left, before the session ends.
		gwOpts.AuditRequired = cfg.Audit.OnFailure == "block"
		queue := audit.NewQueueReporting(store, auditQueueSize, func(err error) {
			log.Error("writing the audit log", "err", err)
			if gw := auditGW.Load(); gw != nil {
				gw.AuditFailed(err)
			}
		}, func() {
			if gw := auditGW.Load(); gw != nil {
				gw.AuditWorking()
			}
		})
		defer queue.Close()
		if keep := cfg.Retention(); keep > 0 {
			stop := pruneAudit(ctx, store, keep, sessionID, log)
			defer stop()
		}
		gwOpts.Recorder = queue
		auditLog = store
		gwOpts.OnClientInfo = func(name, ver string) {
			log.Info("client identified", "client", name, "client_version", ver)
			if err := store.SetClient(context.WithoutCancel(ctx), sessionID, strings.TrimSpace(name+" "+ver)); err != nil {
				log.Error("audit: recording the client", "err", err)
			}
		}
		log.Info("audit log", "path", path)
	}

	var obs observers // the dashboard and the metrics
	var dashLn net.Listener
	var dashOpts dashboard.Options
	var broker *approval.Broker
	if cfg.Dashboard.Enabled {
		ln, err := listenDashboard(cfg.DashboardAddr(), log)
		if err != nil {
			// Nobody can approve without it, so those calls are blocked.
			log.Error("the dashboard couldn't start; calls that need approval will be blocked", "addr", cfg.DashboardAddr(), "err", err)
		} else {
			dashLn = ln
			hub := dashboard.NewHub()
			broker = approval.NewBroker(cfg.Dashboard.ApprovalTimeout, hub.Notify)
			feed := dashboard.NewFeed(200, redactor, hub.Notify)
			gwOpts.Approver = broker
			obs = append(obs, feed)
			dashOpts = dashboard.Options{Hub: hub, Approvals: broker, Feed: feed, Pins: gwOpts.Pins, Version: version, SessionID: sessionID, Logger: log}
		}
	} else if pol.NeedsApproval() {
		log.Warn("policy rules need approval but the dashboard is off: those calls will be blocked", "hint", "dashboard: {enabled: true}")
	}

	// The metrics ask gw for its state once they're served, after it is set.
	var gw *gateway.Gateway
	var metricsLn net.Listener
	var met *metrics.Metrics
	if cfg.Metrics.Enabled {
		ln, err := net.Listen("tcp", cfg.MetricsAddr())
		if err != nil {
			// Unlike the dashboard's, a port picked at random would be no use
			// to Prometheus, so go on without metrics.
			log.Error("metrics couldn't start", "addr", cfg.MetricsAddr(), "err", err)
		} else {
			metricsLn = ln
			mo := metrics.Options{
				Version: version,
				Held:    func() int { return len(gw.Held()) },
				Tools:   func() int { return len(gw.Tools()) },
			}
			if broker != nil {
				mo.Pending = func() int { return len(broker.Pending()) }
			}
			met = metrics.New(mo)
			obs = append(obs, met)
		}
	}

	if len(obs) > 0 {
		gwOpts.Observer = obs
	}
	gw = gateway.New(gwOpts)
	auditGW.Store(gw)
	defer func() {
		if err := gw.Close(); err != nil {
			log.Debug("closing upstreams", "err", err)
		}
	}()

	if dashLn != nil {
		dashOpts.Held = gw.Held
		dashOpts.Servers = gw.Servers
		dashOpts.Policy, dashOpts.Audit, dashOpts.Redactor = pol, auditLog, redactor
		// As the config gives them, without the paths they're resolved to.
		dashOpts.Commands = map[string][]string{}
		for name, sv := range cfg.Servers {
			dashOpts.Commands[name] = sv.Command
		}
		d := dashboard.New(dashOpts)
		dashCtx, stopDash := context.WithCancel(ctx)
		defer stopDash()
		go func() {
			if err := d.Serve(dashCtx, dashLn); err != nil {
				log.Error("dashboard stopped", "err", err)
			}
		}()
		u := d.URL(dashLn.Addr())
		urlFile := cfg.DashboardURLPath()
		if err := writeURLFile(urlFile, u); err != nil {
			log.Error("saving the dashboard's URL", "path", urlFile, "err", err)
		} else {
			defer removeURLFile(urlFile, u)
		}
		// The token stays out of the logs, which other programs may keep.
		log.Info("dashboard", "url", withoutToken(u), "full_url_in", urlFile, "open_with", "portcullis dashboard --open")
	}

	if metricsLn != nil {
		metricsCtx, stopMetrics := context.WithCancel(ctx)
		defer stopMetrics()
		go func() {
			if err := met.Serve(metricsCtx, metricsLn, log); err != nil {
				log.Error("metrics stopped", "err", err)
			}
		}()
		log.Info("metrics", "url", "http://"+metricsLn.Addr().String()+"/metrics")
	}

	if err := connectAll(ctx, gw, cfg, names, opts); err != nil {
		return err
	}
	// Check every server's tools again now that all are known, for the
	// scanner's cross-tool check.
	gw.Resync(ctx)
	for name, reason := range gw.Held() {
		log.Warn("holding back tool", "tool", name, "reason", reason)
	}
	if pol == nil {
		log.Info("no policy: every tool call is allowed")
	} else if unused := pol.Unused(gw.Tools()); len(unused) > 0 {
		log.Warn("policy rules that match no tool", "rules", strings.Join(unused, ", "))
	}
	log.Info("serving", "version", version, "servers", strings.Join(names, ","), "tools", len(gw.Tools()))

	err = gw.Serve(ctx, &mcp.StdioTransport{})
	log.Info("session ended")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// newGuard sets up the guard model. Whether the model is there is checked in
// the background: until it answers, and whenever it fails, results are
// checked with the patterns alone.
func newGuard(ctx context.Context, g config.Guard, log *slog.Logger) (*inject.Guard, error) {
	client, err := ollama.NewClient(cmp.Or(g.Host, os.Getenv("OLLAMA_HOST")), nil)
	if err != nil {
		return nil, fmt.Errorf("inject.guard.host: %w", err)
	}
	guard := inject.NewGuard(client, inject.GuardOptions{Model: g.Model, Timeout: g.Timeout})
	if !isLoopback(client.Host()) {
		log.Warn("the guard model's Ollama isn't on this machine: tool results will be sent to it", "host", client.Host())
	}
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if _, err := client.Show(ctx, guard.Model()); err != nil {
			log.Error("the guard model isn't available; checking results with patterns only",
				"model", guard.Model(), "err", err, "hint", "ollama pull "+guard.Model())
			return
		}
		log.Info("guard model ready", "model", guard.Model(), "host", client.Host())
	}()
	return guard, nil
}

// isLoopback reports whether a URL's host is this machine.
func isLoopback(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Hostname() == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.IsLoopback()
}

// connectAll starts the upstream servers in parallel. If any fails, serve
// fails: a half-working set of tools would be confusing.
func connectAll(ctx context.Context, gw *gateway.Gateway, cfg *config.Config, names []string, opts serveOptions) error {
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			argv := cfg.CommandFor(name)
			// Upstream logs go to stderr, each line tagged with the server's name.
			stderr := &prefixWriter{w: os.Stderr, prefix: "[" + name + "] "}
			cmd := exec.Command(argv[0], argv[1:]...)
			cmd.Stderr = stderr
			connectCtx, cancel := context.WithTimeout(ctx, opts.connectTimeout)
			defer cancel()
			err := gw.Connect(connectCtx, name, &mcp.CommandTransport{Command: cmd, TerminateDuration: opts.grace})
			if err != nil {
				errs[i] = fmt.Errorf("starting server %s (%s): %w", name, strings.Join(argv, " "), err)
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// prefixWriter writes a server's stderr, each line with a prefix. The
// server isn't trusted, so control characters are replaced (escape
// sequences could rewrite the terminal), a line is cut at maxStderrLine
// rather than held in memory however long it gets, and output over
// maxStderrRate is dropped rather than filling the disk.
type prefixWriter struct {
	mu     sync.Mutex
	w      io.Writer
	prefix string
	buf    []byte

	windowStart time.Time
	written     int  // bytes written in the window
	dropping    bool // over the rate; said so once
}

const (
	maxStderrLine = 8 << 10
	maxStderrRate = 64 << 10 // bytes a second
)

// stderrMu keeps lines from different servers from interleaving.
var stderrMu sync.Mutex

func (p *prefixWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.buf = append(p.buf, b...)
	for {
		var line []byte
		switch i := bytes.IndexByte(p.buf, '\n'); {
		case i >= 0 && i <= maxStderrLine:
			line, p.buf = p.buf[:i], p.buf[i+1:]
		case len(p.buf) >= maxStderrLine:
			// Too long, whether or not its end has arrived: cut it.
			line, p.buf = p.buf[:maxStderrLine], p.buf[maxStderrLine:]
		default:
			if len(p.buf) == 0 {
				p.buf = nil // don't pin a large array once it's consumed
			}
			return len(b), nil
		}
		if err := p.writeLine(line); err != nil {
			return len(b), err
		}
	}
}

func (p *prefixWriter) writeLine(line []byte) error {
	now := time.Now()
	if now.Sub(p.windowStart) >= time.Second {
		p.windowStart, p.written, p.dropping = now, 0, false
	}
	p.written += len(line)
	if p.written > maxStderrRate {
		if p.dropping {
			return nil
		}
		p.dropping = true
		line = []byte("(portcullis: dropping this server's stderr over 64 KiB a second)")
	}
	stderrMu.Lock()
	defer stderrMu.Unlock()
	// Tabs are harmless, and common in logs and stack traces.
	parts := strings.Split(string(line), "\t")
	for i, part := range parts {
		parts[i] = clean(part)
	}
	_, err := fmt.Fprintf(p.w, "%s%s\n", p.prefix, strings.Join(parts, "\t"))
	return err
}

// auditQueueSize is how many audit events can wait to be written before
// recording one waits for the disk.
const auditQueueSize = 1024

// auditPruneEvery is how often serve deletes audit events older than
// audit.retention, after doing so once at start.
const auditPruneEvery = time.Hour

// pruneAudit deletes events older than keep now and every auditPruneEvery,
// until the returned function is called; it waits for a prune in progress.
// The running session's row is kept, however long it has been idle.
func pruneAudit(ctx context.Context, store *audit.Store, keep time.Duration, sessionID string, log *slog.Logger) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(auditPruneEvery)
		defer t.Stop()
		for {
			events, sessions, err := store.Prune(ctx, time.Now().Add(-keep), sessionID)
			switch {
			case err != nil && ctx.Err() == nil:
				log.Error("audit: deleting old events", "err", err)
			case events+sessions > 0:
				log.Info("audit: deleted old events", "events", events, "sessions", sessions, "retention", keep)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
