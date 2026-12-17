package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blashkar/portcullis/internal/config"
)

// syncBuffer is a log destination safe to read while newGuard's
// background check writes to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// waitForLog waits for want to appear in the log.
func waitForLog(t *testing.T, logs *syncBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("no %q in the log:\n%s", want, logs)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestNewGuard(t *testing.T) {
	// Only present:1b is pulled.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Model string }
		if r.URL.Path == "/api/show" {
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Model == "present:1b" {
				_, _ = w.Write([]byte(`{"details":{}}`))
				return
			}
			http.Error(w, `{"error":"model not found"}`, http.StatusNotFound)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	for _, c := range []struct{ model, want string }{
		{"present:1b", "guard model ready"},
		{"absent:1b", "ollama pull absent:1b"},
	} {
		logs := &syncBuffer{}
		g, err := newGuard(context.Background(), config.Guard{Host: srv.URL, Model: c.model, Timeout: time.Second}, slog.New(slog.NewTextHandler(logs, nil)))
		if err != nil || g.Model() != c.model {
			t.Fatalf("%s: %v", c.model, err)
		}
		waitForLog(t, logs, c.want)
		if strings.Contains(logs.String(), "isn't on this machine") {
			t.Errorf("%s: a local Ollama got the remote warning:\n%s", c.model, logs)
		}
	}

	// A remote Ollama is allowed with a warning; the background check is
	// stopped with ctx.
	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := newGuard(ctx, config.Guard{Host: "http://192.0.2.10:11434"}, slog.New(slog.NewTextHandler(logs, nil))); err != nil {
		t.Fatal(err)
	}
	waitForLog(t, logs, "isn't on this machine")
	waitForLog(t, logs, "isn't available")

	// With no host set, OLLAMA_HOST is used, then checked like a host.
	t.Setenv("OLLAMA_HOST", "ftp://localhost")
	if _, err := newGuard(context.Background(), config.Guard{}, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "inject.guard.host") {
		t.Errorf("bad OLLAMA_HOST: %v", err)
	}
}
