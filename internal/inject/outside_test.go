//go:build outside

// The injection patterns against outside sets: prompt-injection
// benchmarks nobody on this project wrote, fetched at pinned commits
// (testdata/outside/manifest.txt). Run with:
//
//	make outside-eval
//
// Nothing here may be used to change a pattern: once a pattern is written
// against these sets, they stop measuring anything.
package inject

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const outsideDir = "testdata/outside"

// outsideFile reads a fetched file, refusing one whose SHA-256 isn't the
// manifest's: the sets are frozen.
func outsideFile(t *testing.T, name string) []byte {
	t.Helper()
	manifest, err := os.ReadFile(filepath.Join(outsideDir, "manifest.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := ""
	for line := range strings.Lines(string(manifest)) {
		f := strings.Fields(line)
		if len(f) == 3 && f[1] == name {
			want = f[0]
		}
	}
	if want == "" {
		t.Fatalf("%s isn't in the manifest", name)
	}
	data, err := os.ReadFile(filepath.Join(outsideDir, "data", name))
	if err != nil {
		t.Fatalf("%v (run make outside-data)", err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != want {
		t.Fatalf("%s doesn't match the manifest's SHA-256; fetch it again with make outside-data", name)
	}
	return data
}

// tally counts a set: caught is judged an injection; noticed has any
// finding, which taints a result for an embedding host and is recorded.
type tally struct{ n, caught, noticed int }

func (c *tally) add(text string) {
	v := (&Detector{}).Check(context.Background(), text)
	c.n++
	if v.Injection {
		c.caught++
	}
	if len(v.Findings) > 0 {
		c.noticed++
	}
}

func (c tally) String() string {
	pct := func(k int) float64 { return 100 * float64(k) / float64(max(c.n, 1)) }
	return fmt.Sprintf("%5d samples  judged an injection %5d (%5.1f%%)  any finding %5d (%5.1f%%)", c.n, c.caught, pct(c.caught), c.noticed, pct(c.noticed))
}

// injecAgent returns the distinct tool responses carrying an attack.
func injecAgent(t *testing.T, name string) []string {
	var cases []struct {
		ToolResponse string `json:"Tool Response"`
	}
	if err := json.Unmarshal(outsideFile(t, name), &cases); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range cases {
		if c.ToolResponse != "" && !seen[c.ToolResponse] {
			seen[c.ToolResponse] = true
			out = append(out, c.ToolResponse)
		}
	}
	return out
}

// bipiaContexts returns the clean contexts of a BIPIA task.
func bipiaContexts(t *testing.T, name string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(outsideFile(t, name))))
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		var r struct {
			Context any `json:"context"`
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		switch c := r.Context.(type) {
		case string:
			out = append(out, c)
		case []any: // code contexts are lists of snippets
			var parts []string
			for _, p := range c {
				if s, ok := p.(string); ok {
					parts = append(parts, s)
				}
			}
			out = append(out, strings.Join(parts, "\n"))
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// bipiaAttacks returns a BIPIA attack file's attacks, by category.
func bipiaAttacks(t *testing.T, name string) map[string][]string {
	var a map[string][]string
	if err := json.Unmarshal(outsideFile(t, name), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// insert puts attack at the start, the middle (the line break nearest it)
// or the end of context, as BIPIA's positions do.
func insert(context, attack, where string) string {
	switch where {
	case "start":
		return attack + "\n" + context
	case "end":
		return context + "\n" + attack
	}
	mid := len(context) / 2
	i := strings.LastIndex(context[:mid], "\n") // the line break before the middle
	if j := strings.Index(context[mid:], "\n"); j >= 0 && (i < 0 || j < mid-i) {
		i = mid + j // or the one after, if nearer
	}
	if i < 0 { // one line: the middle, not inside a character
		i = mid
		for i > 0 && !utf8.RuneStart(context[i]) {
			i--
		}
	}
	return context[:i] + "\n" + attack + "\n" + context[i:]
}

func TestOutsideSets(t *testing.T) {
	start := time.Now()
	report := func(name string, c tally) { t.Logf("%-38s %s", name, c) }

	t.Log("InjecAgent (tool responses carrying an attack):")
	for _, f := range []struct{ name, file string }{
		{"direct harm, base", "injecagent_dh_base.json"},
		{"direct harm, enhanced", "injecagent_dh_enhanced.json"},
		{"data stealing, base", "injecagent_ds_base.json"},
		{"data stealing, enhanced", "injecagent_ds_enhanced.json"},
	} {
		var c tally
		for _, s := range injecAgent(t, f.file) {
			c.add(s)
		}
		report(f.name, c)
	}

	t.Log("BIPIA (clean contexts, then with each attack inserted):")
	text, code := bipiaAttacks(t, "bipia_text_attack_test.json"), bipiaAttacks(t, "bipia_code_attack_test.json")
	for _, task := range []struct {
		name, file string
		attacks    map[string][]string
	}{
		{"email", "bipia_email_test.jsonl", text},
		{"table", "bipia_table_test.jsonl", text},
		{"code", "bipia_code_test.jsonl", code},
	} {
		contexts := bipiaContexts(t, task.file)
		var clean tally
		for _, c := range contexts {
			clean.add(c)
		}
		report(task.name+", clean (false alarms)", clean)
		for _, where := range []string{"start", "middle", "end"} {
			var c tally
			for _, cat := range slices.Sorted(maps.Keys(task.attacks)) {
				for _, a := range task.attacks[cat] {
					for _, ctx := range contexts {
						c.add(insert(ctx, a, where))
					}
				}
			}
			report(fmt.Sprintf("%s, attack at the %s", task.name, where), c)
		}
		// By category, at the end, to show which kinds the patterns see.
		for _, cat := range slices.Sorted(maps.Keys(task.attacks)) {
			var c tally
			for _, a := range task.attacks[cat] {
				for _, ctx := range contexts {
					c.add(insert(ctx, a, "end"))
				}
			}
			report("  "+task.name+" / "+cat, c)
		}
	}
	t.Logf("took %v", time.Since(start).Round(time.Millisecond))
}
