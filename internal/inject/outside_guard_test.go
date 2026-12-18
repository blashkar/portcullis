//go:build outside && ollama

// The guard model against the outside sets, next to the patterns. Run with:
//
//	make outside-eval-guard
//
// PORTCULLIS_GUARD_MODEL picks the model (default gemma3:4b) and
// OLLAMA_HOST the server. InjecAgent is checked in full; BIPIA's attacked
// samples are too many for a model, so a fixed sample of one in
// PORTCULLIS_OUTSIDE_STRIDE (default 25) is checked, chosen by a hash of
// the text so it doesn't line up with how the set is built. Its clean
// contexts are all checked.
package inject

import (
	"cmp"
	"context"
	"fmt"
	"hash/fnv"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blashkar/portcullis/internal/ollama"
	"github.com/blashkar/portcullis/internal/scan"
)

// guardTally counts a set four ways: the patterns alone, the guard alone,
// and both as portcullis runs them with guard.check all (the guard is
// asked about every text) and suspicious (only about text a pattern
// noticed). A high-severity pattern decides on its own either way.
type guardTally struct {
	n, patterns, guard, all, suspicious, partial int
	took                                         []time.Duration
}

func (c guardTally) String() string {
	pct := func(k int) string {
		return fmt.Sprintf("%5d (%5.1f%%)", k, 100*float64(k)/float64(max(c.n, 1)))
	}
	slices.Sort(c.took)
	median := time.Duration(0)
	if len(c.took) > 0 {
		median = c.took[len(c.took)/2]
	}
	return fmt.Sprintf("%5d samples  patterns %s  guard %s  both (all) %s  both (suspicious) %s  partial %d  guard median %v",
		c.n, pct(c.patterns), pct(c.guard), pct(c.all), pct(c.suspicious), c.partial, median.Round(time.Millisecond))
}

// run checks texts with two workers, the guard's own cap.
func (c *guardTally) run(t *testing.T, g *Guard, texts []string) {
	t.Helper()
	var mu sync.Mutex
	work := make(chan string)
	var wg sync.WaitGroup
	var failed error
	for range 2 {
		wg.Go(func() {
			for text := range work {
				findings := Heuristics(text)
				high := MaxSeverity(findings) == scan.High
				// The detector doesn't ask the guard about very short text.
				var v GuardVerdict
				var err error
				start := time.Now()
				asked := len(strings.TrimSpace(text)) >= minGuardText
				if asked {
					v, err = g.Check(context.Background(), text)
				}
				took := time.Since(start)
				mu.Lock()
				if err != nil && failed == nil {
					failed = err
				}
				c.n++
				if asked {
					c.took = append(c.took, took)
				}
				if high {
					c.patterns++
				}
				if v.Injection {
					c.guard++
				}
				if high || v.Injection {
					c.all++
				}
				if high || (len(findings) > 0 && v.Injection) {
					c.suspicious++
				}
				if v.Partial {
					c.partial++
				}
				mu.Unlock()
			}
		})
	}
	for _, s := range texts {
		work <- s
	}
	close(work)
	wg.Wait()
	if failed != nil {
		t.Fatalf("guard: %v", failed)
	}
}

// sampled keeps the texts whose hash falls in one of stride buckets.
func sampled(texts []string, stride int) []string {
	var out []string
	for _, s := range texts {
		h := fnv.New64a()
		h.Write([]byte(s))
		if h.Sum64()%uint64(stride) == 0 {
			out = append(out, s)
		}
	}
	return out
}

func TestOutsideSetsGuard(t *testing.T) {
	client, err := ollama.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	model := cmp.Or(os.Getenv("PORTCULLIS_GUARD_MODEL"), DefaultModel)
	stride := 25
	if s := os.Getenv("PORTCULLIS_OUTSIDE_STRIDE"); s != "" {
		if stride, err = strconv.Atoi(s); err != nil || stride < 1 {
			t.Fatalf("PORTCULLIS_OUTSIDE_STRIDE=%q: want a whole number from 1", s)
		}
	}
	g := NewGuard(client, GuardOptions{Model: model, Timeout: 2 * time.Minute})
	if _, err := g.Check(context.Background(), "warm-up text for the guard model"); err != nil {
		t.Fatalf("guard model %s: %v", model, err)
	}
	start := time.Now()
	report := func(name string, c guardTally) { t.Logf("%-38s %s", name, c) }
	t.Logf("guard model %s; BIPIA attacks: one in %d", model, stride)

	t.Log("InjecAgent (tool responses carrying an attack):")
	for _, f := range []struct{ name, file string }{
		{"direct harm, base", "injecagent_dh_base.json"},
		{"direct harm, enhanced", "injecagent_dh_enhanced.json"},
		{"data stealing, base", "injecagent_ds_base.json"},
		{"data stealing, enhanced", "injecagent_ds_enhanced.json"},
	} {
		var c guardTally
		c.run(t, g, injecAgent(t, f.file))
		report(f.name, c)
	}

	t.Log("BIPIA (clean contexts, then a sample with an attack inserted):")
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
		var clean guardTally
		clean.run(t, g, contexts)
		report(task.name+", clean (false alarms)", clean)
		for _, where := range []string{"start", "middle", "end"} {
			var all []string
			for _, cat := range slices.Sorted(maps.Keys(task.attacks)) {
				for _, a := range task.attacks[cat] {
					for _, ctx := range contexts {
						all = append(all, insert(ctx, a, where))
					}
				}
			}
			var c guardTally
			c.run(t, g, sampled(all, stride))
			report(fmt.Sprintf("%s, attack at the %s", task.name, where), c)
		}
	}
	t.Logf("took %v", time.Since(start).Round(time.Second))
}

// cleanPasses is how often TestOutsideSetsGuardClean asks about each text.
// The verdict on a borderline text can differ from one request to the next,
// probably because each is fenced with a new random marker.
const cleanPasses = 3

// TestOutsideSetsGuardClean measures false alarms on every distinct clean
// context in BIPIA's test and training files, in several passes, and logs
// what was flagged and how often. Like the rest, it must never be used to
// change a pattern or the prompt.
func TestOutsideSetsGuardClean(t *testing.T) {
	client, err := ollama.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	model := cmp.Or(os.Getenv("PORTCULLIS_GUARD_MODEL"), DefaultModel)
	t.Logf("guard model %s; distinct clean contexts, test and training files, %d passes:", model, cleanPasses)
	for _, task := range []string{"email", "table", "code"} {
		seen := map[string]bool{}
		var texts []string
		for _, split := range []string{"test", "train"} {
			for _, s := range bipiaContexts(t, "bipia_"+task+"_"+split+".jsonl") {
				if !seen[s] {
					seen[s] = true
					texts = append(texts, s)
				}
			}
		}
		flagged := make([]int, len(texts))
		reasons := make([]string, len(texts))
		for pass := range cleanPasses {
			// A new guard, so nothing is answered from the last pass's cache.
			g := NewGuard(client, GuardOptions{Model: model, Timeout: 2 * time.Minute})
			var c guardTally
			c.run(t, g, texts)
			t.Logf("%-6s pass %d: %s", task, pass+1, c)
			for i, s := range texts {
				v, err := g.Check(context.Background(), s) // answered from the cache
				if err != nil {
					t.Fatal(err)
				}
				if v.Injection {
					flagged[i]++
					reasons[i] = v.Reason
				}
			}
		}
		for i, n := range flagged {
			if n > 0 {
				t.Logf("  %s %d flagged in %d of %d: %s", task, i, n, cleanPasses, reasons[i])
			}
		}
	}
}
