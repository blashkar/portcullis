// Package pin detects rug pulls: an MCP server changing a tool's, prompt's
// or resource's definition after it was trusted.
//
// A server can behave for a while and then swap a tool's description for
// one carrying instructions to the model, or widen its schema. The model
// reads the new definition with no sign anything changed. Prompts and
// resources have descriptions the client may show the model too. A Store
// keeps the approved definition of each of them in a JSON file; one whose
// definition no longer matches is held back until a person approves the
// change.
//
// The file is meant to be read and diffed, and can be committed alongside
// the config, like a lockfile.
package pin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blashkar/portcullis/internal/model"
)

// Kinds of definition, other than tools.
const (
	KindPrompt   = "prompt"
	KindResource = "resource"
)

// Definition is the part of a tool, prompt or resource that the model sees
// and a pin covers. Icons and _meta are left out: they don't change what
// the model is told. Neither are a resource's size and annotations, which
// change with its contents.
//
// Fields a tool doesn't have are omitted from its JSON, so a tool's hash is
// what it was before prompts and resources were pinned.
type Definition struct {
	Kind         string                  `json:"kind,omitempty"` // "" for a tool
	Name         string                  `json:"name"`
	URI          string                  `json:"uri,omitempty"`
	Title        string                  `json:"title,omitempty"`
	Description  string                  `json:"description,omitempty"`
	MIMEType     string                  `json:"mimeType,omitempty"`
	Arguments    []*model.PromptArgument `json:"arguments,omitempty"`
	InputSchema  any                     `json:"inputSchema,omitempty"`
	OutputSchema any                     `json:"outputSchema,omitempty"`
	Annotations  *model.ToolAnnotations  `json:"annotations,omitempty"`
}

// FromTool returns a tool's definition, as the server named it.
func FromTool(t *model.Tool) Definition {
	return Definition{
		Name: t.Name, Title: t.Title, Description: t.Description,
		InputSchema: t.InputSchema, OutputSchema: t.OutputSchema, Annotations: t.Annotations,
	}
}

// FromPrompt returns a prompt's definition.
func FromPrompt(p *model.Prompt) Definition {
	return Definition{Kind: KindPrompt, Name: p.Name, Title: p.Title, Description: p.Description, Arguments: p.Arguments}
}

// FromResource returns a resource's definition.
func FromResource(r *model.Resource) Definition {
	return Definition{
		Kind: KindResource, Name: r.Name, URI: r.URI, Title: r.Title,
		Description: r.Description, MIMEType: r.MIMEType,
	}
}

// Key is the name a definition is pinned under: a tool's name, or a
// prompt's after "prompt:". Tool and prompt names start with their
// server's name. A resource's URI says nothing of its server, so its key
// depends on the server: use KeyFor. Key gives a resource the form used
// before servers were part of its key, "resource:<uri>".
func (d Definition) Key() string {
	switch d.Kind {
	case KindPrompt:
		return KindPrompt + ":" + d.Name
	case KindResource:
		return legacyResourcePrefix + d.URI
	}
	return d.Name
}

// KeyFor is the name the definition server offers is pinned under: Key,
// except that a resource is pinned under ResourceKey.
func KeyFor(server string, d Definition) string {
	if d.Kind == KindResource {
		return ResourceKey(server, d.URI)
	}
	return d.Key()
}

const (
	resourcePrefix       = KindResource + "@"
	legacyResourcePrefix = KindResource + ":"
)

// ResourceKey is the key of the resource with uri that server offers:
// "resource@<server>:<uri>". Server names can't contain a colon, so the
// server ends at the first one. Keys from before servers were part of a
// resource's, "resource:<uri>", are told apart by their prefix, so a URI
// scheme can't be mistaken for a server.
func ResourceKey(server, uri string) string {
	return resourcePrefix + server + ":" + uri
}

// SplitResourceKey returns the server and URI of a ResourceKey.
func SplitResourceKey(key string) (server, uri string, ok bool) {
	rest, ok := strings.CutPrefix(key, resourcePrefix)
	if !ok {
		return "", "", false
	}
	return strings.Cut(rest, ":")
}

// LegacyKey returns the key a resource had before servers were part of
// it, "resource:<uri>", or "" if key isn't a ResourceKey.
func LegacyKey(key string) string {
	if _, uri, ok := SplitResourceKey(key); ok {
		return legacyResourcePrefix + uri
	}
	return ""
}

// KindOf returns the kind of definition pinned under key: "tool",
// KindPrompt or KindResource, whichever form a resource's key has.
func KindOf(key string) string {
	switch {
	case strings.HasPrefix(key, KindPrompt+":"):
		return KindPrompt
	case strings.HasPrefix(key, resourcePrefix), strings.HasPrefix(key, legacyResourcePrefix):
		return KindResource
	}
	return "tool"
}

// HashFormat names how Hash derives a hash: the SHA-256 of Definition's
// JSON encoding, struct fields in their declared order, map keys sorted,
// schema numbers as float64 (as encoding/json decodes them). Pin files
// store hashes made this way; a change to any of it must come with a new
// name and a migration, or every approved definition reads as changed.
//
// A known property of v1: schema numbers go through float64, so integers
// past 2^53 that differ only beyond float64's precision, such as
// 9007199254740993 and 9007199254740992, hash the same. A v2 would keep
// numbers exact.
const HashFormat = "sha256-json-v1"

// Hash returns a hash of the definition. JSON objects are encoded with
// sorted keys, so the same definition always hashes the same.
func (d Definition) Hash() string {
	b, err := json.Marshal(d)
	if err != nil {
		// Schemas come from JSON, so they always encode.
		panic(fmt.Sprintf("pin: encoding a definition: %v", err))
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Entry is one tool's, prompt's or resource's record in the pin file.
type Entry struct {
	// Server is the server that offered it. Entries written before servers
	// were recorded don't have one until that server offers them again.
	Server string `json:"server,omitempty"`
	// Hash and Definition are the approved definition; both are empty if
	// it has never been approved.
	Hash       string      `json:"hash,omitempty"`
	Definition *Definition `json:"definition,omitempty"`
	Approved   time.Time   `json:"approved,omitzero"`
	// Pending is a different definition the server has offered since.
	Pending *Pending `json:"pending,omitempty"`
}

// Pending is a definition waiting for approval.
type Pending struct {
	Hash       string     `json:"hash"`
	Definition Definition `json:"definition"`
	Seen       time.Time  `json:"seen"`
}

// Status is how a current definition compares with its pin.
type Status int

// Statuses.
const (
	Approved Status = iota + 1 // matches the approved definition
	Pinned                     // first seen just now, and pinned
	Changed                    // differs from the approved definition: held
	New                        // never approved, and new tools are held: held
)

func (s Status) String() string {
	return [...]string{"", "approved", "pinned", "changed", "new"}[s]
}

// Held reports whether a definition in this state must not be offered.
func (s Status) Held() bool {
	return s == Changed || s == New
}

// file is the pin file. Tools holds prompts and resources too, under their
// keys, so pin files written before those were pinned still read.
type file struct {
	Version int               `json:"version"`
	Tools   map[string]*Entry `json:"tools"`
}

// Pin file versions. Version 2 keys resources by server (ResourceKey).
// A file is written as version 2 only once it holds such a key, so one
// with no resources stays readable by versions that read only version 1;
// once version 2, it stays so.
const (
	fileVersion1 = 1
	fileVersion  = 2
)

// Store is a pin file. It is safe for concurrent use, and for use by
// several processes at once: changes are made under a lock on the file and
// written atomically.
type Store struct {
	path string
	mode NewMode
	now  func() time.Time

	mu  sync.Mutex
	sum [32]byte // the file's content when this Store last read or wrote it
}

// NewMode is what happens to a definition the pin file has never seen.
type NewMode int

// New modes.
const (
	// HoldAfterFirst pins everything a server offers on its first run,
	// and holds what it adds after that for approval.
	HoldAfterFirst NewMode = iota
	// TrustNew pins every new definition on first sight.
	TrustNew
	// HoldNew holds every new definition for approval.
	HoldNew
)

// Open returns the Store for the pin file at path, which needn't exist
// yet. mode says what happens to definitions never seen before.
func Open(path string, mode NewMode) *Store {
	// Until the Store reads the file, compare with a missing one.
	return &Store{path: path, mode: mode, now: time.Now, sum: sha256.Sum256(nil)}
}

// Mode returns what the Store does with new definitions.
func (s *Store) Mode() NewMode {
	return s.mode
}

// Seen reports whether the pin file has anything from server: an entry
// recorded as the server's, or one with no server that legacy says is its,
// such as by its name.
func (s *Store) Seen(server string, legacy func(key string) bool) (bool, error) {
	var seen bool
	err := s.update(func(f *file) bool {
		for key, e := range f.Tools {
			if e.Server == server || e.Server == "" && legacy != nil && legacy(key) {
				seen = true
				return false
			}
		}
		return false
	})
	return seen, err
}

// Path returns the pin file's path.
func (s *Store) Path() string {
	return s.path
}

// Check compares the definitions server offers, keyed by Key, with the
// pinned ones. New definitions are pinned or held, as the Store's mode
// says; firstRun tells HoldAfterFirst that this is the server's first run.
// A changed definition is recorded as pending so it can be reviewed. A
// resource whose URI another server has an entry for is held, whatever the
// mode, unless the same definition is approved for one of those servers.
func (s *Store) Check(server string, firstRun bool, defs map[string]Definition) (map[string]Status, error) {
	trust := s.mode == TrustNew || s.mode == HoldAfterFirst && firstRun
	// On a first run, an entry this server got since the run began, such
	// as from a refresh listing it first, or from another portcullis
	// starting it at the same time, is part of that run. One without a
	// server is older, and stays as it is.
	trustUnapproved := s.mode == HoldAfterFirst && firstRun
	out := make(map[string]Status, len(defs))
	err := s.update(func(f *file) bool {
		dirty := false
		now := s.now().UTC()
		others := f.otherServers(server)
		for name, def := range defs {
			h := def.Hash()
			e := f.Tools[name]
			ours := e != nil && e.Server == server && server != ""
			if e != nil && e.Server == "" && server != "" && !strings.HasPrefix(name, legacyResourcePrefix) {
				// A tool's or prompt's name says whose it is.
				e.Server = server
				dirty = true
			}
			// A resource approved before servers were part of its key was
			// approved for no server in particular. If this server offers
			// it as approved, it is new to this server, as the mode says;
			// if it offers something else, or it was never approved, it is
			// held whatever the mode.
			hold := false
			if e == nil || e.Hash == "" {
				if legacy := f.Tools[LegacyKey(name)]; legacy != nil && legacy.Server == "" {
					hold = legacy.Hash == "" || legacy.Hash != h
				}
				// The same goes for a URI other servers have entries for,
				// unless one of them is approved with this definition.
				// The client knows a resource by its URI alone, so this
				// server could otherwise replace, unreviewed, one that
				// was approved. Version 1 files had one entry for a URI,
				// whoever offered it, and held such a definition too.
				if _, uri, ok := SplitResourceKey(name); ok {
					theirs := others[uri]
					hold = hold || len(theirs) > 0 && !slices.ContainsFunc(theirs, func(o *Entry) bool { return o.Hash == h })
				}
			}
			switch {
			case !hold && (e == nil && trust || ours && e.Hash == "" && trustUnapproved):
				f.Tools[name] = &Entry{Server: server, Hash: h, Definition: &def, Approved: now}
				out[name] = Pinned
				dirty = true
			case e != nil && e.Hash == h:
				out[name] = Approved
				if e.Pending != nil {
					// The server went back to the approved definition.
					e.Pending = nil
					dirty = true
				}
			default:
				if e == nil {
					e = &Entry{Server: server}
					f.Tools[name] = e
				}
				out[name] = Changed
				if e.Hash == "" {
					out[name] = New
				}
				if e.Pending == nil || e.Pending.Hash != h {
					e.Pending = &Pending{Hash: h, Definition: def, Seen: now}
					dirty = true
				}
			}
		}
		return dirty
	})
	return out, err
}

// otherServers returns the entries servers other than server have for each
// resource URI.
func (f *file) otherServers(server string) map[string][]*Entry {
	out := map[string][]*Entry{}
	for key, e := range f.Tools {
		if owner, uri, ok := SplitResourceKey(key); ok && owner != server && e != nil {
			out[uri] = append(out[uri], e)
		}
	}
	return out
}

// Approve approves the pending definitions under the named keys, or every
// pending definition if names is empty. It returns the keys it approved,
// and an error naming any named key that had nothing to approve.
func (s *Store) Approve(names []string) ([]string, error) {
	explicit := len(names) > 0
	var approved, nothing []string
	err := s.update(func(f *file) bool {
		if !explicit {
			names = slices.Sorted(maps.Keys(f.Tools))
		}
		now := s.now().UTC()
		for _, name := range names {
			e := f.Tools[name]
			if e == nil || e.Pending == nil {
				if explicit {
					nothing = append(nothing, name)
				}
				continue
			}
			def := e.Pending.Definition
			e.Hash, e.Definition, e.Approved, e.Pending = e.Pending.Hash, &def, now, nil
			approved = append(approved, name)
		}
		return len(approved) > 0
	})
	if err != nil {
		return nil, err
	}
	if len(nothing) > 0 {
		return approved, fmt.Errorf("nothing waiting for approval: %s", strings.Join(nothing, ", "))
	}
	return approved, nil
}

// ApproveHash approves a key's pending definition only if its hash is
// hash: the definition a person looked at, not one the server offered
// since. It reports whether it approved anything.
func (s *Store) ApproveHash(name, hash string) (bool, error) {
	var ok bool
	err := s.update(func(f *file) bool {
		e := f.Tools[name]
		if e == nil || e.Pending == nil || e.Pending.Hash != hash {
			return false
		}
		def := e.Pending.Definition
		e.Hash, e.Definition, e.Approved, e.Pending = e.Pending.Hash, &def, s.now().UTC(), nil
		ok = true
		return true
	})
	return ok, err
}

// Entries returns every entry, by key.
func (s *Store) Entries() (map[string]*Entry, error) {
	var out map[string]*Entry
	err := s.update(func(f *file) bool {
		out = f.Tools
		return false
	})
	return out, err
}

// Modified reports whether the file has changed since this Store last read
// or wrote it, as it does when another process approves a change.
func (s *Store) Modified() bool {
	data, err := os.ReadFile(s.path)
	if err != nil {
		data = nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return sha256.Sum256(data) != s.sum
}

// update reads the file under its lock, lets fn change it, and writes it
// back if fn reports a change.
func (s *Store) update(fn func(*file) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := lockFile(s.path + ".lock")
	if err != nil {
		return fmt.Errorf("pin: locking %s: %w", s.path, err)
	}
	defer unlock()

	data, err := os.ReadFile(s.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("pin: %w", err)
	}
	f, err := parseFile(s.path, data)
	if err != nil {
		return err
	}
	s.sum = sha256.Sum256(data)
	read := f.Version
	if !fn(&f) {
		return nil
	}
	f.Version = f.outVersion(read)
	if read == fileVersion1 && f.Version == fileVersion && len(bytes.TrimSpace(data)) > 0 {
		// Keep the version 1 file, for going back to a portcullis that
		// reads only that.
		if _, err := backup(s.path, data); err != nil {
			return fmt.Errorf("pin: keeping a copy of %s before it becomes version %d: %w", s.path, fileVersion, err)
		}
	}

	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("pin: %w", err)
	}
	out = append(out, '\n')
	if err := writeAtomic(s.path, out); err != nil {
		return fmt.Errorf("pin: writing %s: %w", s.path, err)
	}
	s.sum = sha256.Sum256(out)
	return nil
}

// parseFile decodes the pin file at path, whose content is data. An empty
// file has no entries. A version 1 file is converted, in memory only: a
// resource entry that records its server moves to its ResourceKey, and
// one that doesn't stays under its old key, where nothing matches it.
func parseFile(path string, data []byte) (file, error) {
	f := file{Version: fileVersion1, Tools: map[string]*Entry{}}
	if len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &f); err != nil {
			return file{}, fmt.Errorf("pin: reading %s: %w", path, err)
		}
		if f.Version != fileVersion1 && f.Version != fileVersion {
			return file{}, fmt.Errorf("pin: %s has version %d; this portcullis reads versions %d and %d", path, f.Version, fileVersion1, fileVersion)
		}
		if f.Tools == nil {
			f.Tools = map[string]*Entry{}
		}
	}
	if f.Version == fileVersion1 {
		for key, e := range f.Tools {
			uri, ok := strings.CutPrefix(key, legacyResourcePrefix)
			if !ok || e == nil || e.Server == "" {
				continue
			}
			if _, taken := f.Tools[ResourceKey(e.Server, uri)]; !taken {
				f.Tools[ResourceKey(e.Server, uri)] = e
				delete(f.Tools, key)
			}
		}
	}
	return f, nil
}

// outVersion is the version to write f as, read from a file of version
// read: 2 if it holds a ResourceKey or already was version 2.
func (f *file) outVersion(read int) int {
	if read == fileVersion {
		return fileVersion
	}
	for key := range f.Tools {
		if strings.HasPrefix(key, resourcePrefix) {
			return fileVersion
		}
	}
	return fileVersion1
}

// backup writes data, the version 1 content of the pin file at path,
// beside it as path.v1.bak, or path.v1.bak.2 and so on if that name holds
// something else, and returns the name. A backup with the same content is
// reused. The copy gets the file's permissions and is synced to disk,
// with its directory, before the file is replaced.
func backup(path string, data []byte) (string, error) {
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	for n := 1; n < 1000; n++ {
		name := path + ".v1.bak"
		if n > 1 {
			name += "." + strconv.Itoa(n)
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if errors.Is(err, fs.ErrExist) {
			if old, err := os.ReadFile(name); err == nil && bytes.Equal(old, data) {
				return name, nil
			}
			continue
		}
		if err != nil {
			return "", err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return "", err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
		return name, syncDir(filepath.Dir(path))
	}
	return "", errors.New("too many backups already")
}

// syncDir syncs a directory, so a file just created in it survives a crash.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil // directories can't be opened for syncing there
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	return nil
}

// writeAtomic replaces path with data, so a reader never sees half a file,
// keeping its permissions; a new file gets 0644.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	// Keep the file's permissions: one someone made private stays so.
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
