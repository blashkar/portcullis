package pin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/blashkar/portcullis/internal/model"
)

func res(desc string) Definition {
	return FromResource(&model.Resource{URI: "notes://meeting", Name: "meeting", Description: desc})
}

// writeV1 writes a version 1 pin file holding entries and returns its path.
func writeV1(t *testing.T, entries map[string]*Entry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pins.json")
	b, err := json.MarshalIndent(file{Version: 1, Tools: entries}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readVersion(t *testing.T, path string) (int, map[string]*Entry) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f.Version, f.Tools
}

func approved(d Definition, server string) *Entry {
	return &Entry{Server: server, Hash: d.Hash(), Definition: &d}
}

func TestResourceKeys(t *testing.T) {
	k := ResourceKey("docs", "notes://todo")
	if k != "resource@docs:notes://todo" || KindOf(k) != KindResource || KindOf("resource:notes://todo") != KindResource {
		t.Errorf("key %q", k)
	}
	if s, u, ok := SplitResourceKey(k); !ok || s != "docs" || u != "notes://todo" {
		t.Errorf("split = %q %q %v", s, u, ok)
	}
	// An old key whose URI scheme looks like a server isn't a ResourceKey.
	if _, _, ok := SplitResourceKey("resource:notes://todo"); ok || LegacyKey("resource:notes://todo") != "" {
		t.Error("an old key read as a new one")
	}
	if LegacyKey(k) != "resource:notes://todo" || KeyFor("docs", res("x")) != "resource@docs:notes://meeting" || KeyFor("docs", def("x")) != "add" {
		t.Error("LegacyKey or KeyFor")
	}
}

// A version 1 file is migrated the first time something is written, with
// a copy of it kept; reading it changes nothing.
func TestVersion1Migrates(t *testing.T) {
	r := res("Notes.")
	path := writeV1(t, map[string]*Entry{"resource:notes://meeting": approved(r, "n"), "n__add": approved(def("x"), "n")})
	orig, _ := os.ReadFile(path)

	s := Open(path, HoldNew)
	entries, err := s.Entries()
	if err != nil || entries["resource@n:notes://meeting"] == nil {
		t.Fatalf("entries = %v, %v", entries, err)
	}
	if now, _ := os.ReadFile(path); string(now) != string(orig) {
		t.Fatal("reading the file changed it")
	}
	if _, err := os.Stat(path + ".v1.bak"); err == nil {
		t.Fatal("reading made a backup")
	}
	// Approved under its new key; writing moves the file to version 2.
	st, err := s.Check("n", false, map[string]Definition{"resource@n:notes://meeting": r, "n__new": def("y")})
	if err != nil || st["resource@n:notes://meeting"] != Approved || st["n__new"] != New {
		t.Fatalf("Check = %v, %v", st, err)
	}
	if v, tools := readVersion(t, path); v != 2 || tools["resource@n:notes://meeting"] == nil || tools["resource:notes://meeting"] != nil {
		t.Errorf("version %d, %v", v, tools)
	}
	bak, err := os.ReadFile(path + ".v1.bak")
	if err != nil || string(bak) != string(orig) {
		t.Fatalf("backup: %v", err)
	}
	if fi, _ := os.Stat(path + ".v1.bak"); fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v", fi.Mode().Perm())
	}
	// Later writes neither back up again nor go back to version 1.
	if _, err := s.Approve(nil); err != nil {
		t.Fatal(err)
	}
	if v, _ := readVersion(t, path); v != 2 {
		t.Errorf("version %d after another write", v)
	}
	if m, _ := filepath.Glob(path + ".v1.bak*"); len(m) != 1 {
		t.Errorf("backups %v", m)
	}
}

// A backup name that holds something else isn't overwritten; one with the
// same content is reused.
func TestBackupNames(t *testing.T) {
	path := writeV1(t, map[string]*Entry{"resource:notes://meeting": approved(res("a"), "n")})
	orig, _ := os.ReadFile(path)
	if err := os.WriteFile(path+".v1.bak", []byte("something else"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, TrustNew).Check("n", false, map[string]Definition{"n__x": def("x")}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path + ".v1.bak"); string(b) != "something else" {
		t.Error("an existing backup was overwritten")
	}
	if b, err := os.ReadFile(path + ".v1.bak.2"); err != nil || string(b) != string(orig) {
		t.Errorf("second backup: %v", err)
	}

	path = writeV1(t, map[string]*Entry{"resource:notes://meeting": approved(res("a"), "n")})
	orig, _ = os.ReadFile(path)
	if err := os.WriteFile(path+".v1.bak", orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if name, err := backup(path, orig); err != nil || name != path+".v1.bak" {
		t.Errorf("identical backup not reused: %q, %v", name, err)
	}
}

// If the copy can't be written, the file stays as it was.
func TestBackupFailureKeepsVersion1(t *testing.T) {
	path := writeV1(t, map[string]*Entry{"resource:notes://meeting": approved(res("a"), "n")})
	orig, _ := os.ReadFile(path)
	for i := range 1000 {
		name := path + ".v1.bak"
		if i > 0 {
			name += "." + strconv.Itoa(i+1)
		}
		if err := os.WriteFile(name, []byte("taken"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(path, TrustNew).Check("n", false, map[string]Definition{"n__x": def("x")}); err == nil || !strings.Contains(err.Error(), "keeping a copy") {
		t.Fatalf("err = %v", err)
	}
	if now, _ := os.ReadFile(path); string(now) != string(orig) {
		t.Error("the file changed though its copy couldn't be written")
	}
}

// A file with no resources stays version 1, which older versions read.
func TestNoResourcesStaysVersion1(t *testing.T) {
	path := writeV1(t, map[string]*Entry{"n__add": approved(def("x"), "n")})
	if _, err := Open(path, TrustNew).Check("n", false, map[string]Definition{"n__sub": def("y")}); err != nil {
		t.Fatal(err)
	}
	if v, _ := readVersion(t, path); v != 1 {
		t.Errorf("version %d", v)
	}
	if _, err := os.Stat(path + ".v1.bak"); err == nil {
		t.Error("backed up a file that didn't change version")
	}
}

// A version this portcullis doesn't know is refused, as version 1 readers
// refuse version 2.
func TestUnknownVersionRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(path, []byte(`{"version": 3, "tools": {}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, TrustNew).Entries(); err == nil || !strings.Contains(err.Error(), "version 3") {
		t.Errorf("err = %v", err)
	}
}

// Two stores migrating the same file at once make one backup and a valid
// version 2 file with both changes.
func TestConcurrentMigration(t *testing.T) {
	path := writeV1(t, map[string]*Entry{"resource:notes://meeting": approved(res("a"), "n")})
	var wg sync.WaitGroup
	for _, name := range []string{"n__a", "n__b"} {
		wg.Go(func() {
			if _, err := Open(path, TrustNew).Check("n", false, map[string]Definition{name: def(name)}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	v, tools := readVersion(t, path)
	if v != 2 || tools["n__a"] == nil || tools["n__b"] == nil || tools["resource@n:notes://meeting"] == nil {
		t.Errorf("version %d, %v", v, tools)
	}
	if m, _ := filepath.Glob(path + ".v1.bak*"); len(m) != 1 {
		t.Errorf("backups %v", m)
	}
}

// A read-only file of version 1 is read as converted, and never written.
func TestReadOnlyReadsVersion1(t *testing.T) {
	r := res("a")
	path := writeV1(t, map[string]*Entry{"resource:notes://meeting": approved(r, "n")})
	orig, _ := os.ReadFile(path)
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := ro.Check("n", false, map[string]Definition{"resource@n:notes://meeting": r}); err != nil || st["resource@n:notes://meeting"] != Approved {
		t.Errorf("Check = %v, %v", st, err)
	}
	if now, _ := os.ReadFile(path); string(now) != string(orig) {
		t.Error("a read-only file changed")
	}
}

// A resource approved before servers were part of its key, which no server
// owns: the same definition is new to a server, as the mode says; another
// definition, or one never approved, is held whatever the mode.
func TestLegacyResourceEntries(t *testing.T) {
	r, other := res("a"), res("b")
	never := &Entry{Pending: &Pending{Hash: r.Hash(), Definition: r}}
	modes := []struct {
		name     string
		mode     NewMode
		firstRun bool
		pinsNew  bool
	}{
		{"trust-new", TrustNew, false, true},
		{"hold-after-first, first run", HoldAfterFirst, true, true},
		{"hold-after-first, later", HoldAfterFirst, false, false},
		{"hold", HoldNew, false, false},
	}
	for _, m := range modes {
		for _, c := range []struct {
			name   string
			legacy *Entry
			offer  Definition
			want   Status
		}{
			{"same definition", approved(r, ""), r, map[bool]Status{true: Pinned, false: New}[m.pinsNew]},
			{"other definition", approved(r, ""), other, New},
			{"never approved", never, r, New},
		} {
			path := writeV1(t, map[string]*Entry{"resource:notes://meeting": c.legacy})
			key := ResourceKey("n", "notes://meeting")
			st, err := Open(path, m.mode).Check("n", m.firstRun, map[string]Definition{key: c.offer})
			if err != nil || st[key] != c.want {
				t.Errorf("%s, %s: %v, %v; want %v", m.name, c.name, st[key], err, c.want)
			}
			// The old entry stays, matched by nothing.
			if _, tools := readVersion(t, path); tools["resource:notes://meeting"] == nil {
				t.Errorf("%s, %s: the old entry is gone", m.name, c.name)
			}
		}
	}
}

// Another server offering a URI gets its own entry: it doesn't share the
// first server's approval.
func TestResourceApprovalIsPerServer(t *testing.T) {
	s := newStore(t, HoldAfterFirst)
	r := res("a")
	if st, _ := s.Check("good", true, map[string]Definition{ResourceKey("good", "notes://meeting"): r}); st[ResourceKey("good", "notes://meeting")] != Pinned {
		t.Fatalf("good: %v", st)
	}
	if st, _ := s.Check("bad", false, map[string]Definition{ResourceKey("bad", "notes://meeting"): r}); st[ResourceKey("bad", "notes://meeting")] != New {
		t.Errorf("bad: %v", st)
	}
}

// A URI that other servers' entries hold is trusted on sight only with a
// definition approved for one of them. Any other is held whatever the mode,
// on a server's first run too, and stays held until it is approved. That is
// so for a version 1 file, where the URI had one entry for all servers, and
// for a version 2 file.
func TestResourceDifferingFromAnotherServers(t *testing.T) {
	const uri = "notes://meeting"
	r, other := res("a"), res("b")
	changed := approved(r, "good")
	changed.Pending = &Pending{Hash: other.Hash(), Definition: other}
	never := &Entry{Server: "good", Pending: &Pending{Hash: other.Hash(), Definition: other}}
	for _, m := range []struct {
		name string
		mode NewMode
	}{{"trust-new", TrustNew}, {"hold-after-first", HoldAfterFirst}, {"hold", HoldNew}} {
		for _, c := range []struct {
			name   string
			theirs *Entry
			offer  Definition
			held   bool
		}{
			{"approved definition", approved(r, "good"), r, m.mode == HoldNew},
			{"other definition", approved(r, "good"), other, true},
			{"definition waiting for approval", changed, other, true},
			{"never approved", never, other, true},
		} {
			for version, key := range map[int]string{1: "resource:" + uri, 2: ResourceKey("good", uri)} {
				path := filepath.Join(t.TempDir(), "pins.json")
				b, err := json.Marshal(file{Version: version, Tools: map[string]*Entry{key: c.theirs}})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, b, 0o600); err != nil {
					t.Fatal(err)
				}
				s, mine := Open(path, m.mode), ResourceKey("new", uri)
				// The second listing is as another first run: still held.
				for range 2 {
					st, err := s.Check("new", true, map[string]Definition{mine: c.offer})
					if err != nil || st[mine].Held() != c.held {
						t.Errorf("version %d, %s, %s: %v, %v; want held %v", version, m.name, c.name, st[mine], err, c.held)
					}
				}
				if !c.held {
					continue
				}
				if ok, err := s.ApproveHash(mine, c.offer.Hash()); !ok || err != nil {
					t.Fatalf("approving: %v, %v", ok, err)
				}
				if st, err := s.Check("new", false, map[string]Definition{mine: c.offer}); err != nil || st[mine] != Approved {
					t.Errorf("version %d, %s, %s: %v, %v after approval", version, m.name, c.name, st[mine], err)
				}
			}
		}
	}
}

// A server's own entry isn't another server's: a resource held in a refresh
// during the server's first run is pinned by the first-run listing.
func TestOwnResourceHeldBeforeTheFirstRunListing(t *testing.T) {
	s := newStore(t, HoldAfterFirst)
	key := ResourceKey("n", "notes://meeting")
	for _, c := range []struct {
		firstRun bool
		want     Status
	}{{false, New}, {true, Pinned}} {
		if st, err := s.Check("n", c.firstRun, map[string]Definition{key: res("a")}); err != nil || st[key] != c.want {
			t.Errorf("first run %v: %v, %v; want %v", c.firstRun, st[key], err, c.want)
		}
	}
}

// A changed old resource held in a refresh isn't pinned by a first-run
// listing after it.
func TestLegacyResourceHeldBeforeAFirstRun(t *testing.T) {
	r := res("a")
	path := writeV1(t, map[string]*Entry{"resource:notes://meeting": approved(r, "")})
	s := Open(path, HoldAfterFirst)
	key := ResourceKey("n", "notes://meeting")
	for _, firstRun := range []bool{false, true} {
		if st, err := s.Check("n", firstRun, map[string]Definition{key: res("b")}); err != nil || st[key] != New {
			t.Errorf("first run %v: %v, %v", firstRun, st, err)
		}
	}
}

// Writing the pin file keeps its permissions.
func TestWriteKeepsPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(path, []byte(`{"version": 1, "tools": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, TrustNew).Check("n", false, map[string]Definition{"n__a": def("a")}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
}
