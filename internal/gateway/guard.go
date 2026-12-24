package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/audit"
	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/model"
	"github.com/blashkar/portcullis/internal/pin"
)

// CodeToolHeld is the JSON-RPC error code for a call to a tool portcullis
// is holding back: one whose definition changed, that hasn't been approved,
// or that looks poisoned.
const CodeToolHeld = core.CodeToolHeld

// ScanOptions configure the tool-poisoning scanner.
type ScanOptions = core.ScanOptions

// DefaultPinPoll is how often the gateway checks the pin file for tools
// approved by "portcullis pin approve".
const DefaultPinPoll = 2 * time.Second

// firstRunKey marks the context of the first listing of a server the pin
// file has nothing from, whose definitions HoldAfterFirst pins.
type firstRunKey struct{}

// check pins and scans what an upstream offers, keyed by pin key, and says
// which of it to hold back, reporting each outcome.
func (g *Gateway) check(ctx context.Context, u *upstream, offered map[string]core.Offering) (map[string]core.DefinitionCheck, error) {
	return g.core.Check(u.name, ctx.Value(firstRunKey{}) == true, offered, func(key string, def pin.Definition, c core.DefinitionCheck) {
		g.report(u, key, def, c)
	})
}

// maxReports is how many reports the gateway remembers per definition
// name, so a server flipping between versions isn't reported each time.
const maxReports = 4

// report logs and records what checking a tool, prompt or resource found,
// once per version of its definition: a server re-listing it doesn't
// repeat the report.
func (g *Gateway) report(u *upstream, name string, def pin.Definition, c core.DefinitionCheck) {
	var method string
	switch {
	case c.Status == pin.Changed:
		method = audit.DefinitionChanged
	case c.Held != "":
		method = audit.DefinitionHeld
	case len(c.Findings) > 0:
		method = audit.DefinitionFlagged
	case c.Status == pin.Pinned:
		method = audit.DefinitionPinned
	default:
		return
	}
	if g.reportedBefore(u, name, method+"|"+def.Hash()) {
		return
	}

	var findings []string
	for _, f := range c.Findings {
		findings = append(findings, f.String())
	}
	e := audit.Event{
		Time: time.Now(), Direction: audit.Internal, Upstream: u.name, Method: method, Tool: name,
		Reason: c.Held, Findings: strings.Join(findings, "; "), IsError: c.Held != "",
	}
	if method != audit.DefinitionPinned && (g.opts.Recorder != nil || g.opts.Observer != nil) {
		e.Params = marshal(def)
	}
	attrs := []any{"upstream", u.name, pin.KindOf(name), name}
	if c.Held != "" {
		attrs = append(attrs, "reason", c.Held)
	}
	if len(findings) > 0 {
		attrs = append(attrs, "findings", e.Findings)
	}
	switch {
	case c.Held != "":
		g.log.Warn(pin.KindOf(name)+" held back", attrs...)
	case method == audit.DefinitionFlagged:
		g.log.Warn(pin.KindOf(name)+" definition flagged", attrs...)
	default:
		g.log.Info(pin.KindOf(name)+" pinned", attrs...)
	}
	g.record(context.Background(), e, Details{})
}

// reportedBefore reports whether report was already made for name, and
// remembers it if not. It keeps the last maxReports reports per name.
func (g *Gateway) reportedBefore(u *upstream, name, report string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	past := u.reported[name]
	if slices.Contains(past, report) {
		return true
	}
	if len(past) == maxReports {
		past = past[1:]
	}
	if u.reported == nil {
		u.reported = map[string][]string{}
	}
	u.reported[name] = append(slices.Clip(past), report)
	return false
}

// forgetReports forgets the reports about definitions of kind the upstream
// no longer lists, so what is remembered is bounded by what it lists now.
// g.mu must be held.
func (g *Gateway) forgetReports(u *upstream, kind string, listed map[string]core.Offering) {
	for name := range u.reported {
		if _, ok := listed[name]; !ok && pin.KindOf(name) == kind {
			delete(u.reported, name)
		}
	}
}

// guard is receiving middleware that refuses to call held tools, get held
// prompts and read held resources, with an error saying why, rather than
// the SDK's bare "unknown tool".
func (g *Gateway) guard(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		var key, reason string
		switch p := req.GetParams().(type) {
		case *mcp.CallToolParamsRaw:
			if method == "tools/call" {
				key = p.Name
			}
		case *mcp.GetPromptParams:
			if method == "prompts/get" {
				key = pin.FromPrompt(&model.Prompt{Name: p.Name}).Key()
			}
		case *mcp.ReadResourceParams:
			if method == "resources/read" {
				key, reason = g.heldResource(p.URI)
			}
		}
		if key != "" && g.opts.AuditRequired && g.auditDown.Load() {
			return nil, &jsonrpc.Error{
				Code: CodeAuditUnavailable,
				Message: "portcullis: the audit log can't be written, so calls are refused until it can " +
					"(audit.on_failure: block); see portcullis's log",
			}
		}
		if key != "" && reason == "" {
			reason = g.heldReason(key)
		}
		if key != "" && reason != "" {
			return nil, refuseHeld(ctx, key, reason)
		}
		return next(ctx, method, req)
	}
}

// refuseHeld is the error for a call to something held back.
func refuseHeld(ctx context.Context, key, reason string) error {
	if n := core.NoteFrom(ctx); n != nil {
		n.Held = reason
	}
	data, _ := json.Marshal(map[string]string{"reason": reason})
	return &jsonrpc.Error{
		Code:    CodeToolHeld,
		Message: fmt.Sprintf("portcullis: %s is held back: %s", key, reason),
		Data:    data,
	}
}

// CodeAuditUnavailable is the JSON-RPC error code for a call refused
// because the audit log can't be written and Options.AuditRequired is set.
const CodeAuditUnavailable = -32032

// AuditFailed notes that writing the audit log failed. With
// Options.AuditRequired, calls are refused until AuditWorking.
func (g *Gateway) AuditFailed(err error) {
	if g.opts.AuditRequired && !g.auditDown.Swap(true) {
		g.log.Error("the audit log can't be written: refusing calls until it can", "err", err)
	}
}

// AuditWorking notes that a write to the audit log succeeded.
func (g *Gateway) AuditWorking() {
	if g.auditDown.Swap(false) {
		g.log.Info("the audit log is written again: accepting calls")
	}
}

// heldReason says why the tool, prompt or resource with pin key name is
// held back, or returns "" if it isn't.
func (g *Gateway) heldReason(name string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, u := range g.upstreams {
		if r, ok := u.held[name]; ok {
			return r
		}
	}
	return ""
}

// heldResource returns the key of the resource with uri and, if it is
// held back, why. A server that offers the URI is read from, whatever
// another holds; if none does, the first server, by name, that holds it
// says why.
func (g *Gateway) heldResource(uri string) (key, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if owner, ok := g.resources[uri]; ok {
		return pin.ResourceKey(owner, uri), ""
	}
	for _, name := range slices.Sorted(maps.Keys(g.upstreams)) {
		k := pin.ResourceKey(name, uri)
		if r, ok := g.upstreams[name].held[k]; ok {
			return k, r
		}
	}
	return pin.FromResource(&model.Resource{URI: uri}).Key(), ""
}

// Held returns the tools, prompts and resources being held back, by pin
// key, with the reasons.
func (g *Gateway) Held() map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]string{}
	for _, u := range g.upstreams {
		for name, r := range u.held {
			out[name] = r
		}
	}
	return out
}

// otherToolNames returns the tool names of every upstream but one, both
// client-facing and as the servers name them, for the cross-tool check.
func (g *Gateway) otherToolNames(upstream string) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for name, u := range g.upstreams {
		if name == upstream {
			continue
		}
		for _, n := range u.names {
			out = append(out, n, prefixed(name, n))
		}
	}
	return out
}

// Resync fetches every upstream's tools, prompts and resources again and
// rechecks them. serve calls it once all upstreams are connected, so the
// cross-tool check sees them all.
func (g *Gateway) Resync(ctx context.Context) {
	g.mu.Lock()
	var us []*upstream
	for _, u := range g.upstreams {
		us = append(us, u)
	}
	g.mu.Unlock()
	for _, u := range us {
		if err := errors.Join(g.syncTools(ctx, u), g.syncPrompts(ctx, u), g.syncResources(ctx, u)); err != nil {
			g.log.Warn("refreshing upstream lists", "upstream", u.name, "err", err)
		}
	}
}

// watchPins resyncs when the pin file changes, so anything approved with
// "portcullis pin approve" while serve runs is offered without a restart.
func (g *Gateway) watchPins(ctx context.Context) {
	if g.opts.Pins == nil {
		return
	}
	every := g.opts.PinPoll
	if every <= 0 {
		every = DefaultPinPoll
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if g.opts.Pins.Modified() {
				g.log.Info("pin file changed; rechecking tools", "path", g.opts.Pins.Path())
				g.Resync(ctx)
			}
		}
	}
}
