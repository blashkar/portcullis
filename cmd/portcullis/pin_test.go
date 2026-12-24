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

// pin diff prints the command that approves exactly what it showed, and
// approve with that hash refuses anything else.
func TestPinApproveByHash(t *testing.T) {
	d1, d2 := resDef("First."), resDef("Second.")
	path := writePins(t, map[string]*pin.Entry{"resource@docs:notes://todo": pendingEntry(d1, "docs")})
	opts := pinOptions{file: path}
	var out bytes.Buffer
	if err := runPinDiff(&out, opts, nil); err != nil {
		t.Fatal(err)
	}
	want := "portcullis pin approve resource@docs:notes://todo@" + d1.Hash()
	if !strings.Contains(out.String(), want) {
		t.Fatalf("diff doesn't suggest %q:\n%s", want, out.String())
	}
	// The server offers something else before the person approves.
	if _, err := pin.Open(path, pin.HoldNew).Check("docs", false, map[string]pin.Definition{"resource@docs:notes://todo": d2}); err != nil {
		t.Fatal(err)
	}
	err := runPinApprove(&bytes.Buffer{}, opts, []string{"resource@docs:notes://todo@" + d1.Hash()})
	if err == nil || !strings.Contains(err.Error(), "isn't "+d1.Hash()) {
		t.Errorf("approved a definition nobody reviewed: %v", err)
	}
	// The old resource name with a hash works too, and a bare name says
	// which hash it approved.
	out.Reset()
	if err := runPinApprove(&out, opts, []string{"resource:notes://todo@" + d2.Hash()}); err != nil || !strings.Contains(out.String(), "("+d2.Hash()+")") {
		t.Errorf("approve with the old name: %v, %s", err, out.String())
	}
}

// Suggested commands quote what the server named, and none is suggested
// for a name with characters a person can't see.
func TestPinSuggestedCommandsAreQuoted(t *testing.T) {
	d := def("x")
	for _, c := range []struct{ name, want string }{
		{"fs__x; touch pwned", "portcullis pin approve 'fs__x; touch pwned@" + d.Hash() + "'"},
		{"fs__$(touch pwned)", "portcullis pin approve 'fs__$(touch pwned)@" + d.Hash() + "'"},
		{"fs__x\ntouch pwned", "no command is suggested"},
		{"fs__\u202ex", "no command is suggested"},
	} {
		path := writePins(t, map[string]*pin.Entry{c.name: pendingEntry(d, "fs")})
		var out bytes.Buffer
		if err := runPinDiff(&out, pinOptions{file: path}, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), c.want) {
			t.Errorf("%q:\n%s", c.name, out.String())
		}
	}
}

func def(desc string) pin.Definition {
	return pin.FromTool(&model.Tool{Name: "x", Description: desc, InputSchema: map[string]any{"type": "object"}})
}
