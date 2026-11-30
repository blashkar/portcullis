package pin

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"sync"
)

// ReadOnly is a pin file that is only read, never written: a reviewed set
// of approved definitions. Nothing is pinned on first sight; a definition
// it doesn't approve, or that differs from the approved one, is held. It
// works where the file, or its directory, can't be written.
type ReadOnly struct {
	path string

	mu      sync.Mutex
	entries map[string]*Entry
	sum     [32]byte // the content the entries came from
}

// OpenReadOnly reads the pin file at path. A file that is missing,
// unreadable or invalid is an error: with nothing approved, nothing could
// be offered.
func OpenReadOnly(path string) (*ReadOnly, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pin: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("pin: %s is empty", path)
	}
	f, err := parseFile(path, data)
	if err != nil {
		return nil, err
	}
	return &ReadOnly{path: path, entries: f.Tools, sum: sha256.Sum256(data)}, nil
}

// Path returns the pin file's path.
func (r *ReadOnly) Path() string { return r.path }

// Reload reads the file again if it changed. If the new content can't be
// read or isn't a valid pin file, as while it's being replaced, the
// entries read last are kept and the error returned: a bad file never
// approves anything, and never clears what was approved. changed reports
// whether new entries were loaded.
func (r *ReadOnly) Reload() (changed bool, err error) {
	data, err := os.ReadFile(r.path)
	if err != nil {
		return false, fmt.Errorf("pin: %w", err)
	}
	sum := sha256.Sum256(data)
	r.mu.Lock()
	defer r.mu.Unlock()
	if sum == r.sum {
		return false, nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return false, errors.New("pin: " + r.path + " is empty")
	}
	f, err := parseFile(r.path, data)
	if err != nil {
		return false, err
	}
	r.entries, r.sum = f.Tools, sum
	return true, nil
}

// Check compares definitions with the approved ones. firstRun is ignored:
// a read-only file never pins anything.
func (r *ReadOnly) Check(_ string, _ bool, defs map[string]Definition) (map[string]Status, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]Status, len(defs))
	for key, def := range defs {
		e := r.entries[key]
		switch {
		case e == nil || e.Hash == "":
			out[key] = New
		case e.Hash == def.Hash():
			out[key] = Approved
		default:
			out[key] = Changed
		}
	}
	return out, nil
}
