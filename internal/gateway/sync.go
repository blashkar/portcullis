package gateway

import (
	"context"
	"iter"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/config"
	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/mcpadapt"
	"github.com/blashkar/portcullis/internal/pin"
	"github.com/blashkar/portcullis/internal/scan"
)

// feature describes one list an upstream offers (its tools, prompts or
// resources) for syncFeature.
type feature[T any] struct {
	list    string // "tools", "prompts" or "resources", for logs
	kind    string // what pin.KindOf says of its pin keys
	enabled func(*mcp.ServerCapabilities) bool
	fetch   func(context.Context, *mcp.ClientSession) iter.Seq2[*T, error]
	// offer picks what to offer from what the server listed, by the name
	// the client will know it by. It is called with u.syncMu held.
	offer func(u *upstream, items []*T) map[string]*T
	def   func(*T) pin.Definition
	scan  func(x *T, others []string) []scan.Finding
	// add offers x to the client under name, and reports whether it did.
	add    func(u *upstream, name string, x *T) bool
	remove func(names ...string)
	// offered is the upstream's set of names now offered. g.mu must be
	// held.
	offered func(u *upstream) *map[string]bool
	// withdrawn, if set, is told the names no longer offered. g.mu is
	// held.
	withdrawn func(u *upstream, names []string)
}

// syncFeature lists one of an upstream's features, checks each definition
// and offers the ones that pass, withdrawing the ones no longer listed.
func syncFeature[T any](ctx context.Context, g *Gateway, u *upstream, f feature[T]) error {
	if u.caps == nil || !f.enabled(u.caps) {
		return nil
	}
	u.syncMu.Lock()
	defer u.syncMu.Unlock()
	s, err := g.session(u.name)
	if err != nil {
		return nil // it exited; upstreamExited cleans up
	}

	items, full, err := collect(f.fetch(ctx, s))
	if err != nil {
		return err
	}
	if !full {
		g.tooLong(u.name, f.list)
	}
	offered := f.offer(u, items)

	others := g.otherToolNames(u.name)
	keys := make(map[string]string, len(offered)) // name → pin key
	toCheck := make(map[string]core.Offering, len(offered))
	for name, x := range offered {
		def := f.def(x)
		keys[name] = pin.KeyFor(u.name, def)
		toCheck[keys[name]] = core.Offering{Def: def, Scan: func() []scan.Finding { return f.scan(x, others) }}
	}
	checks, err := g.check(ctx, u, toCheck)
	if err != nil {
		return err
	}

	seen := map[string]bool{}
	held := map[string]string{}
	for name, x := range offered {
		key := keys[name]
		if r := checks[key].Held; r != "" {
			held[key] = r
			continue
		}
		if f.add(u, name, x) {
			seen[name] = true
		}
	}
	g.mu.Lock()
	gone := stale(*f.offered(u), seen)
	g.mu.Unlock()
	f.remove(gone...)

	g.mu.Lock()
	defer g.mu.Unlock()
	if f.withdrawn != nil {
		f.withdrawn(u, gone)
	}
	*f.offered(u) = seen
	g.setHeld(u, f.kind, held)
	g.forgetReports(u, f.kind, toCheck)
	return nil
}

func (g *Gateway) syncTools(ctx context.Context, u *upstream) error {
	return syncFeature(ctx, g, u, feature[mcp.Tool]{
		list:    "tools",
		kind:    "tool",
		enabled: func(c *mcp.ServerCapabilities) bool { return c.Tools != nil },
		fetch: func(ctx context.Context, s *mcp.ClientSession) iter.Seq2[*mcp.Tool, error] {
			return s.Tools(ctx, nil)
		},
		offer: func(u *upstream, tools []*mcp.Tool) map[string]*mcp.Tool {
			offered := map[string]*mcp.Tool{}
			var names []string
			for _, t := range tools {
				names = append(names, t.Name)
				if !validObjectSchema(t.InputSchema) {
					g.log.Warn("skipping tool with an invalid input schema", "upstream", u.name, "tool", t.Name)
					continue
				}
				ft := checkedTool(t)
				ft.Name = prefixed(u.name, t.Name)
				offered[ft.Name] = ft
			}
			g.mu.Lock()
			u.names = names
			g.mu.Unlock()
			return offered
		},
		def:  func(t *mcp.Tool) pin.Definition { return pin.FromTool(mcpadapt.Tool(t)) },
		scan: func(t *mcp.Tool, others []string) []scan.Finding { return scan.Tool(mcpadapt.Tool(t), others) },
		add: func(u *upstream, name string, t *mcp.Tool) bool {
			g.server.AddTool(t, g.toolHandler(u.name, strings.TrimPrefix(name, u.name+config.Separator)))
			return true
		},
		remove:  g.server.RemoveTools,
		offered: func(u *upstream) *map[string]bool { return &u.tools },
	})
}

func (g *Gateway) syncPrompts(ctx context.Context, u *upstream) error {
	return syncFeature(ctx, g, u, feature[mcp.Prompt]{
		list:    "prompts",
		kind:    pin.KindPrompt,
		enabled: func(c *mcp.ServerCapabilities) bool { return c.Prompts != nil },
		fetch: func(ctx context.Context, s *mcp.ClientSession) iter.Seq2[*mcp.Prompt, error] {
			return s.Prompts(ctx, nil)
		},
		offer: func(u *upstream, prompts []*mcp.Prompt) map[string]*mcp.Prompt {
			offered := map[string]*mcp.Prompt{}
			for _, p := range prompts {
				fp := checkedPrompt(p)
				fp.Name = prefixed(u.name, p.Name)
				offered[fp.Name] = fp
			}
			return offered
		},
		def:  func(p *mcp.Prompt) pin.Definition { return pin.FromPrompt(mcpadapt.Prompt(p)) },
		scan: func(p *mcp.Prompt, others []string) []scan.Finding { return scan.Prompt(mcpadapt.Prompt(p), others) },
		add: func(u *upstream, name string, p *mcp.Prompt) bool {
			g.server.AddPrompt(p, g.promptHandler(u.name, name, strings.TrimPrefix(name, u.name+config.Separator)))
			return true
		},
		remove:  g.server.RemovePrompts,
		offered: func(u *upstream) *map[string]bool { return &u.prompts },
	})
}

func (g *Gateway) promptHandler(upstream, name, original string) mcp.PromptHandler {
	return func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		s, err := g.session(upstream)
		if err != nil {
			return nil, err
		}
		defer g.expectProgress(upstream, req.Params.GetProgressToken())()
		res, err := s.GetPrompt(ctx, &mcp.GetPromptParams{Meta: req.Params.Meta, Name: original, Arguments: req.Params.Arguments})
		if err != nil {
			return nil, g.checkError(ctx, name, err)
		}
		if berr := g.screenPrompt(ctx, name, res); berr != nil {
			return nil, berr
		}
		return res, nil
	}
}

func (g *Gateway) syncResources(ctx context.Context, u *upstream) error {
	return syncFeature(ctx, g, u, feature[mcp.Resource]{
		list:    "resources",
		kind:    pin.KindResource,
		enabled: func(c *mcp.ServerCapabilities) bool { return c.Resources != nil },
		fetch: func(ctx context.Context, s *mcp.ClientSession) iter.Seq2[*mcp.Resource, error] {
			return s.Resources(ctx, nil)
		},
		// URIs aren't namespaced, so the first server to offer one keeps it.
		offer: func(u *upstream, resources []*mcp.Resource) map[string]*mcp.Resource {
			offered := map[string]*mcp.Resource{}
			for _, r := range resources {
				g.mu.Lock()
				owner, taken := g.resources[r.URI]
				g.mu.Unlock()
				if taken && owner != u.name {
					g.log.Warn("skipping resource another server already offers", "upstream", u.name, "uri", r.URI, "owner", owner)
					continue
				}
				offered[r.URI] = checkedResource(r)
			}
			return offered
		},
		def: func(r *mcp.Resource) pin.Definition { return pin.FromResource(mcpadapt.Resource(r)) },
		scan: func(r *mcp.Resource, others []string) []scan.Finding {
			return scan.Resource(mcpadapt.Resource(r), others)
		},
		add: func(u *upstream, uri string, r *mcp.Resource) bool {
			g.mu.Lock()
			owner, taken := g.resources[uri]
			if !taken {
				g.resources[uri] = u.name
			}
			g.mu.Unlock()
			if taken && owner != u.name {
				g.log.Warn("skipping resource another server already offers", "upstream", u.name, "uri", uri, "owner", owner)
				return false
			}
			if err := addResource(g.server, r, g.resourceHandler(u.name)); err != nil {
				g.log.Warn("skipping resource", "upstream", u.name, "uri", uri, "err", err)
				if !taken {
					g.mu.Lock()
					delete(g.resources, uri)
					g.mu.Unlock()
				}
				return false
			}
			return true
		},
		remove:  g.server.RemoveResources,
		offered: func(u *upstream) *map[string]bool { return &u.resources },
		withdrawn: func(u *upstream, uris []string) {
			for _, uri := range uris {
				if g.resources[uri] == u.name {
					delete(g.resources, uri)
				}
			}
		},
	})
}

// checkedTool returns the part of t that is scanned and pinned, to offer
// in its place. Other fields, _meta and icons included, could carry text
// past the checks, so they're left out.
func checkedTool(t *mcp.Tool) *mcp.Tool {
	out := &mcp.Tool{Name: t.Name, Title: t.Title, Description: t.Description, InputSchema: t.InputSchema, OutputSchema: t.OutputSchema}
	if a := t.Annotations; a != nil {
		out.Annotations = &mcp.ToolAnnotations{
			DestructiveHint: a.DestructiveHint, IdempotentHint: a.IdempotentHint,
			OpenWorldHint: a.OpenWorldHint, ReadOnlyHint: a.ReadOnlyHint, Title: a.Title,
		}
	}
	return out
}

// checkedPrompt returns the part of p that is scanned and pinned.
func checkedPrompt(p *mcp.Prompt) *mcp.Prompt {
	out := &mcp.Prompt{Name: p.Name, Title: p.Title, Description: p.Description}
	for _, a := range p.Arguments {
		if a != nil {
			out.Arguments = append(out.Arguments, &mcp.PromptArgument{Name: a.Name, Title: a.Title, Description: a.Description, Required: a.Required})
		}
	}
	return out
}

// checkedResource returns the part of r that is scanned and pinned, with
// its size, and its annotations if they hold no free text: known audience
// roles, a priority from 0 to 1 and an RFC 3339 time.
func checkedResource(r *mcp.Resource) *mcp.Resource {
	out := &mcp.Resource{URI: r.URI, Name: r.Name, Title: r.Title, Description: r.Description, MIMEType: r.MIMEType, Size: r.Size}
	if a := r.Annotations; a != nil && wellFormed(a) {
		c := *a
		c.Audience = slices.Clone(a.Audience)
		out.Annotations = &c
	}
	return out
}

func wellFormed(a *mcp.Annotations) bool {
	for _, role := range a.Audience {
		if role != "user" && role != "assistant" {
			return false
		}
	}
	if a.LastModified != "" {
		if _, err := time.Parse(time.RFC3339, a.LastModified); err != nil {
			return false
		}
	}
	return a.Priority >= 0 && a.Priority <= 1
}
