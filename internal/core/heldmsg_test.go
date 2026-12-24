package core

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/blashkar/portcullis/internal/model"
	"github.com/blashkar/portcullis/internal/pin"
)

// The held message's suggested command quotes the key, which holds the
// server's own text, and names none for a key with invisible characters.
func TestHeldMessageQuotesTheKey(t *testing.T) {
	k := New(Options{Pins: pin.Open(filepath.Join(t.TempDir(), "pins.json"), pin.HoldNew)})
	for key, want := range map[string]string{
		"fs__read":           "`portcullis pin diff fs__read`",
		"fs__x; touch pwned": "`portcullis pin diff 'fs__x; touch pwned'`",
		"fs__x\ntouch pwned": "`portcullis pin list` and `portcullis pin diff`,",
	} {
		out, err := k.Check("fs", false, map[string]Offering{key: {Def: pin.FromTool(&model.Tool{Name: key})}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if held := out[key].Held; !strings.Contains(held, want) || strings.Contains(held, "touch pwned`") {
			t.Errorf("%q: %s", key, held)
		}
	}
}
