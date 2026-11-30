package gateway

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/audit"
)

// brokenRecorder fails every write while broken is set.
type brokenRecorder struct {
	mu     sync.Mutex
	broken bool
	events []audit.Event
}

func (r *brokenRecorder) Record(_ context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.broken {
		return errors.New("disk full")
	}
	r.events = append(r.events, e)
	return nil
}

func (r *brokenRecorder) set(broken bool) {
	r.mu.Lock()
	r.broken = broken
	r.mu.Unlock()
}

func TestAuditOnFailureBlocks(t *testing.T) {
	var calls atomic.Int64
	rec := &brokenRecorder{}
	h := startWith(t, map[string]*mcp.Server{"fs": countingServer(&calls)}, func(o *Options) {
		o.Recorder = rec
		o.AuditRequired = true
	})
	rec.set(true)
	// Whatever is recorded next fails, this call's event at the latest.
	_, _ = h.call("fs__read_file", map[string]any{"path": "/a"})
	before := calls.Load()
	// Until a write works again, calls are refused before reaching the server.
	_, err := h.call("fs__read_file", map[string]any{"path": "/a"})
	var we *jsonrpc.Error
	if !errors.As(err, &we) || we.Code != CodeAuditUnavailable {
		t.Fatalf("call while the audit log is down: %v", err)
	}
	if n := calls.Load(); n != before {
		t.Errorf("a refused call reached the server")
	}

	rec.set(false)
	h.gw.AuditWorking()
	if _, err := h.call("fs__read_file", map[string]any{"path": "/a"}); err != nil {
		t.Errorf("after the audit log works again: %v", err)
	}
	if n := calls.Load(); n != before+1 {
		t.Errorf("the server got %d calls; want %d", n, before+1)
	}
}

// Without on_failure: block, a failing audit log only logs.
func TestAuditFailureOnlyLogsByDefault(t *testing.T) {
	var calls atomic.Int64
	rec := &brokenRecorder{broken: true}
	h := startWith(t, map[string]*mcp.Server{"fs": countingServer(&calls)}, func(o *Options) { o.Recorder = rec })
	for range 3 {
		if _, err := h.call("fs__read_file", map[string]any{"path": "/a"}); err != nil {
			t.Fatal(err)
		}
	}
	if n := calls.Load(); n != 3 {
		t.Errorf("the server got %d calls; want 3", n)
	}
}
