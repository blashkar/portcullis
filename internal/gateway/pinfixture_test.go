package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/pin"
)

// fixtureServers are MCP servers offering the reference servers' real tool
// definitions, and one offering awkward tools, prompts and resources.
func fixtureServers(t *testing.T) map[string]*mcp.Server {
	t.Helper()
	servers := map[string]*mcp.Server{}
	reply := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	}
	files, _ := filepath.Glob("../scan/testdata/*.json")
	if len(files) == 0 {
		t.Fatal("no reference definitions")
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var tools []*mcp.Tool
		if err := json.Unmarshal(data, &tools); err != nil {
			t.Fatal(err)
		}
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		s := newUpstream(name)
		for _, tool := range tools {
			s.AddTool(tool, reply)
		}
		servers[name] = s
	}

	data, err := os.ReadFile("testdata/pins/extra.json")
	if err != nil {
		t.Fatal(err)
	}
	var extra struct {
		Tools     []*mcp.Tool     `json:"tools"`
		Prompts   []*mcp.Prompt   `json:"prompts"`
		Resources []*mcp.Resource `json:"resources"`
	}
	if err := json.Unmarshal(data, &extra); err != nil {
		t.Fatal(err)
	}
	s := newUpstream("extra")
	for _, tool := range extra.Tools {
		s.AddTool(tool, reply)
	}
	for _, p := range extra.Prompts {
		s.AddPrompt(p, func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
			return &mcp.GetPromptResult{}, nil
		})
	}
	for _, r := range extra.Resources {
		s.AddResource(r, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return &mcp.ReadResourceResult{}, nil
		})
	}
	servers["extra"] = s
	return servers
}

// pinHashes returns the hash pinned under each key.
func pinHashes(t *testing.T, path string) map[string]string {
	t.Helper()
	entries, err := pin.Open(path, pin.HoldNew).Entries()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for key, e := range entries {
		out[key] = e.Hash
	}
	return out
}

// The hashes pins record for real definitions, and awkward ones, must not
// change: a different hash holds every tool every user has approved.
// testdata/pins was recorded with portcullis v0.3.0.
func TestPinHashesDontChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.json")
	startWith(t, fixtureServers(t), func(o *Options) {
		o.Pins = pin.Open(path, pin.TrustNew)
	})
	got, err := json.MarshalIndent(pinHashes(t, path), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	golden := "testdata/pins/hashes.json"
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("testdata/pins/v0.3.0.pins.json", data, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("pin hashes changed:\n%s", got)
	}
}

// A pin file written by v0.3.0 still approves every definition: nothing is
// held, and everything is offered.
func TestOldPinFileStillApproves(t *testing.T) {
	data, err := os.ReadFile("testdata/pins/v0.3.0.pins.json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	h := startWith(t, fixtureServers(t), func(o *Options) {
		o.Pins = pin.Open(path, pin.HoldNew) // anything not approved is held
	})
	if held := h.gw.Held(); len(held) != 0 {
		t.Errorf("held: %v", held)
	}
	var tools []string
	for key := range pinHashes(t, path) {
		if pin.KindOf(key) == "tool" {
			tools = append(tools, key)
		}
	}
	slices.Sort(tools)
	if got := h.toolNames(); !slices.Equal(got, tools) {
		t.Errorf("offered %d tools, approved %d", len(got), len(tools))
	}
}
