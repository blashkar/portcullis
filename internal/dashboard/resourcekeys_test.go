package dashboard

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/blashkar/portcullis/internal/audit"
	"github.com/blashkar/portcullis/internal/model"
	"github.com/blashkar/portcullis/internal/pin"
)

// A server's resource held after an upgrade is compared with what was
// approved for any server before, so a change shows as one.
func TestHeldViewComparesWithOldResourceApproval(t *testing.T) {
	var s *Server
	f := startDashboardWith(t, func(srv *Server) { s = srv })
	old := pin.FromResource(&model.Resource{URI: "notes://todo", Name: "todo", Description: "Old notes."})
	now := pin.FromResource(&model.Resource{URI: "notes://todo", Name: "todo", Description: "New notes."})
	key := pin.ResourceKey("docs", "notes://todo")
	b, _ := json.Marshal(map[string]any{"version": 2, "tools": map[string]any{
		"resource:notes://todo": map[string]any{"hash": old.Hash(), "definition": old},
		key:                     map[string]any{"server": "docs", "pending": map[string]any{"hash": now.Hash(), "definition": now}},
	}})
	if err := os.WriteFile(f.pins.Path(), b, 0o644); err != nil {
		t.Fatal(err)
	}
	f.heldMu.Lock()
	f.heldM[key] = "it is new and hasn't been approved"
	f.heldMu.Unlock()
	views := s.heldView()
	if len(views) != 1 || views[0].Status != "changed" {
		t.Fatalf("views = %+v", views)
	}
	var diff []string
	for _, l := range views[0].Diff {
		diff = append(diff, l.Text)
	}
	if d := strings.Join(diff, "\n"); !strings.Contains(d, "-   Old notes.") || !strings.Contains(d, "+   New notes.") {
		t.Errorf("diff:\n%s", d)
	}
}

// Timeline rows name a resource as one, in either form of its key.
func TestTimelineResourceKeys(t *testing.T) {
	for _, key := range []string{"resource:notes://todo", "resource@docs:notes://todo"} {
		s := tell(Event{Event: audit.Event{Method: audit.DefinitionHeld, Tool: key, Reason: "it is new"}})
		if s.verdict != "Resource held back" {
			t.Errorf("%s: %q", key, s.verdict)
		}
	}
}
