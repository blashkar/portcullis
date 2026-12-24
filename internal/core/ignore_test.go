package core

import (
	"testing"

	"github.com/blashkar/portcullis/internal/glob"
	"github.com/blashkar/portcullis/internal/model"
	"github.com/blashkar/portcullis/internal/pin"
	"github.com/blashkar/portcullis/internal/scan"
)

// scan.ignore patterns match a resource's key, and the key it had before
// servers were part of it; a URI scheme can't pass for a server.
func TestScanIgnoreResourceKeys(t *testing.T) {
	ignore, err := glob.Compile([]string{"resource:notes://*", "resource@docs:*"})
	if err != nil {
		t.Fatal(err)
	}
	k := New(Options{Scan: ScanOptions{Enabled: true, Ignore: ignore}})
	scanned := map[string]bool{}
	offer := func(server, uri string) {
		key := pin.ResourceKey(server, uri)
		_, err := k.Check(server, false, map[string]Offering{key: {
			Def:  pin.FromResource(&model.Resource{URI: uri}),
			Scan: func() []scan.Finding { scanned[key] = true; return nil },
		}}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	offer("any", "notes://todo") // old pattern, any server
	offer("docs", "file:///a")   // new pattern for server docs
	offer("evil", "docs:x")      // a scheme named like the server
	offer("evil", "file:///b")   // nothing matches
	for key, want := range map[string]bool{
		pin.ResourceKey("any", "notes://todo"): false,
		pin.ResourceKey("docs", "file:///a"):   false,
		pin.ResourceKey("evil", "docs:x"):      true,
		pin.ResourceKey("evil", "file:///b"):   true,
	} {
		if scanned[key] != want {
			t.Errorf("%s scanned = %v, want %v", key, scanned[key], want)
		}
	}
}
