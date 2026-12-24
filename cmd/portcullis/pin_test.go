package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blashkar/portcullis/internal/model"
	"github.com/blashkar/portcullis/internal/pin"
)

func resDef(desc string) pin.Definition {
	return pin.FromResource(&model.Resource{URI: "notes://todo", Name: "todo", Description: desc})
}

// writePins writes a version 2 pin file with entries.
func writePins(t *testing.T, entries map[string]*pin.Entry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pins.json")
	b, err := json.Marshal(map[string]any{"version": 2, "tools": entries})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func approvedEntry(d pin.Definition, server string) *pin.Entry {
	return &pin.Entry{Server: server, Hash: d.Hash(), Definition: &d}
}

func pendingEntry(d pin.Definition, server string) *pin.Entry {
	return &pin.Entry{Server: server, Pending: &pin.Pending{Hash: d.Hash(), Definition: d}}
}

// resource:<uri> names a server's resource after an upgrade, even with
// the old entry still under that name, and diff compares with it.
func TestPinOldResourceNames(t *testing.T) {
	path := writePins(t, map[string]*pin.Entry{
		"resource:notes://todo":      approvedEntry(resDef("Old notes."), ""),
		"resource@docs:notes://todo": pendingEntry(resDef("New notes."), "docs"),
	})
	opts := pinOptions{file: path}
	var out bytes.Buffer
	if err := runPinDiff(&out, opts, []string{"resource:notes://todo"}); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !strings.Contains(s, "resource@docs:notes://todo: new for this server") || !strings.Contains(s, "-   Old notes.") || !strings.Contains(s, "+   New notes.") {
		t.Errorf("diff:\n%s", s)
	}
	out.Reset()
	if err := runPinList(&out, opts); err != nil || !strings.Contains(out.String(), "legacy (no server)") {
		t.Errorf("list: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := runPinApprove(&out, opts, []string{"resource:notes://todo"}); err != nil || !strings.Contains(out.String(), "approved resource@docs:notes://todo") {
		t.Errorf("approve: %v, %s", err, out.String())
	}
}

// With more than one server's, resource:<uri> is ambiguous.
func TestPinAmbiguousResourceName(t *testing.T) {
	path := writePins(t, map[string]*pin.Entry{
		"resource@a:notes://todo": pendingEntry(resDef("x"), "a"),
		"resource@b:notes://todo": pendingEntry(resDef("y"), "b"),
	})
	err := runPinApprove(&bytes.Buffer{}, pinOptions{file: path}, []string{"resource:notes://todo"})
	if err == nil || !strings.Contains(err.Error(), "resource@a:notes://todo, resource@b:notes://todo") {
		t.Errorf("err = %v", err)
	}
}
