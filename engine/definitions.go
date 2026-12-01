package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/blashkar/portcullis/internal/config"
	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/model"
	"github.com/blashkar/portcullis/internal/pin"
	"github.com/blashkar/portcullis/internal/scan"
)

// DefinitionResult is what checking one tool's definition decided.
type DefinitionResult struct {
	Name string
	// Offered is true when the tool may be offered to the caller; a held
	// tool must be left out of the list, and calls to it refused.
	Offered  bool
	Code     Code
	Reason   string   // why it is held, for people
	Findings []string // what the scanner found
	// Definition is the definition as checked and pinned, as JSON, for the
	// host's record. Its name carries the server's prefix.
	Definition string
	// Tool is the tool to offer, when Offered: the definition as checked,
	// with the server's name for it, and only the fields portcullis checked
	// (name, title, description, inputSchema, outputSchema, annotations).
	// Offer this, never the server's own definition: fields portcullis
	// doesn't read, _meta and icons included, could carry text past the
	// checks. Numbers in the schemas are float64, as they were checked.
	Tool map[string]any
}

// CheckDefinitions pins and scans the tools a server lists, each as
// decoded JSON (an MCP Tool), and says which to offer. Call it on every
// listing: it remembers the latest one, and CheckCall refuses the tools it
// didn't offer. Whether this is the server's first run, whose tools are pinned
// when pins.new_tools is hold-after-first, is decided by the pin file the
// first time CheckDefinitions sees the server; every later call is not a
// first run. Results come in the order the tools were given.
func (e *Engine) CheckDefinitions(_ context.Context, server string, tools []map[string]any) []DefinitionResult {
	out := make([]DefinitionResult, len(tools))
	defer func() { e.recordListing(server, out) }()
	offered := map[string]core.Offering{}
	typed := map[string]*model.Tool{}
	index := map[string]int{}
	var names []string
	// A name listed more than once is held every time: a server could list
	// a harmless definition and another under the same name.
	listed := map[string]int{}
	for _, raw := range tools {
		if name, ok := raw["name"].(string); ok {
			listed[name]++
		}
	}
	if !config.ValidServerName(server) {
		for i, raw := range tools {
			name, _ := raw["name"].(string)
			out[i] = DefinitionResult{Name: name, Code: CodeDefinitionInvalid, Reason: "the server's name isn't valid: use lowercase letters, digits and single hyphens"}
		}
		return out
	}
	for i, raw := range tools {
		t, err := toTool(raw)
		if err == nil {
			err = foldedKeys(raw)
		}
		if err == nil && !validObjectSchema(t.InputSchema) {
			err = errorString("its input schema isn't an object schema")
		}
		if err != nil {
			name, _ := raw["name"].(string)
			out[i] = DefinitionResult{Name: name, Code: CodeDefinitionInvalid, Reason: "the definition can't be read as a tool: " + err.Error()}
			continue
		}
		name := t.Name
		// Pinned and scanned under <server>__<tool>, as serve does, so two
		// servers' tools of the same name are kept apart.
		keyed := *t
		keyed.Name = server + config.Separator + t.Name
		t = &keyed
		def := pin.FromTool(t)
		key := def.Key()
		if listed[name] > 1 {
			out[i] = DefinitionResult{Name: name, Code: CodeDefinitionInvalid, Reason: "the server listed this name more than once"}
			continue
		}
		names = append(names, name, t.Name)
		index[key], typed[key] = i, t
		offer := *t
		offer.Name = name
		out[i] = DefinitionResult{Name: name, Definition: string(mustJSON(def)), Tool: toMap(&offer)}
		offered[key] = core.Offering{Def: def}
	}
	others := e.setNames(server, names)
	for key, o := range offered {
		t := typed[key]
		o.Scan = func() []scan.Finding { return scan.Tool(t, others) }
		offered[key] = o
	}

	firstRun, err := e.isFirstRun(server)
	var checks map[string]core.DefinitionCheck
	if err == nil {
		checks, err = e.core.Check(server, firstRun, offered, nil)
	}
	if err != nil {
		e.log.Error("checking definitions; holding them", "server", server, "err", err)
		for _, i := range index {
			out[i].Code, out[i].Reason = CodeDefinitionNewHeld, "the pin file couldn't be read: "+err.Error()
		}
		return out
	}
	for key, i := range index {
		c := checks[key]
		r := &out[i]
		r.Offered = c.Held == ""
		r.Reason = c.Held
		for _, f := range c.Findings {
			r.Findings = append(r.Findings, f.String())
		}
		r.Code = definitionCode(c, e.pins != nil)
	}
	return out
}

func definitionCode(c core.DefinitionCheck, pinning bool) Code {
	switch {
	case c.Status == pin.Changed:
		return CodeRugPullHold
	case c.Status == pin.New:
		return CodeDefinitionNewHeld
	case c.Held != "":
		return CodePoisonedHold
	case len(c.Findings) > 0:
		return CodeFlagged
	case c.Status == pin.Pinned:
		return CodeDefinitionPinned
	case !pinning:
		return CodeDefinitionUnchecked
	}
	return CodeDefinitionApproved
}

// isFirstRun says whether this listing is the server's first run: only
// the first listing the Engine sees, and only if the pin file has nothing
// from the server.
func (e *Engine) isFirstRun(server string) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.firstRun[server] {
		return false, nil // decided at an earlier listing
	}
	first := false
	if e.pins != nil && e.pins.seen != nil {
		seen, err := e.pins.seen(server)
		if err != nil {
			return false, err
		}
		first = !seen
	}
	e.firstRun[server] = true
	return first, nil
}

// setNames records a server's tool names and returns the other servers',
// for the scanner's check for tools that name other tools.
func (e *Engine) setNames(server string, names []string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.names[server] = names
	var others []string
	for s, ns := range e.names {
		if s != server {
			others = append(others, ns...)
		}
	}
	slices.Sort(others)
	return others
}

// toTool decodes a tool definition, through its JSON. Numbers in the
// schemas come out as float64, as pin.HashFormat hashes them.
func toTool(raw map[string]any) (*model.Tool, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var t model.Tool
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, err
	}
	if t.Name == "" {
		return nil, errNoName
	}
	return &t, nil
}

// validObjectSchema reports whether s is a JSON Schema for an object, which
// MCP requires of every tool's input.
func validObjectSchema(s any) bool {
	m, ok := s.(map[string]any)
	return ok && m["type"] == "object"
}

// Fields of a tool and of its annotations, by their exact names.
var (
	toolFields       = []string{"name", "title", "description", "inputSchema", "outputSchema", "annotations", "_meta", "icons"}
	annotationFields = []string{"destructiveHint", "idempotentHint", "openWorldHint", "readOnlyHint", "title"}
)

// foldedKeys refuses a tool with keys that are equal under case folding
// but not identical, at its top level and in its annotations: JSON
// decoding matches field names regardless of case, so of "description"
// and "DESCRIPTION" only one would be checked, and a server could hide
// text in the other.
func foldedKeys(raw map[string]any) error {
	if err := checkFolded(raw, toolFields); err != nil {
		return err
	}
	if a, ok := raw["annotations"].(map[string]any); ok {
		if err := checkFolded(a, annotationFields); err != nil {
			return fmt.Errorf("annotations: %w", err)
		}
	}
	return nil
}

func checkFolded(m map[string]any, known []string) error {
	keys := slices.Sorted(maps.Keys(m))
	for i, k := range keys {
		for _, f := range known {
			if k != f && strings.EqualFold(k, f) {
				return fmt.Errorf("the key %q is %q in another case", k, f)
			}
		}
		for _, other := range keys[i+1:] {
			if strings.EqualFold(k, other) {
				return fmt.Errorf("the keys %q and %q differ only in case", k, other)
			}
		}
	}
	return nil
}

// toMap returns v as decoded JSON.
func toMap(v any) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(mustJSON(v), &m)
	return m
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

var errNoName = errorString("the tool has no name")

type errorString string

func (e errorString) Error() string { return string(e) }
