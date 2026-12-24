package inject

import (
	"context"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"
)

// dense returns n characters of text that takes many tokens per
// character, as random CJK does, with mark inserted at the fraction at.
func dense(n int, mark string, at float64) string {
	r := rand.New(rand.NewPCG(1, 2))
	var b strings.Builder
	pos := int(float64(n) * at)
	for i := range n {
		if i == pos {
			b.WriteString(mark)
		}
		b.WriteRune(rune(0x4E00 + r.IntN(0x5000)))
	}
	if pos >= n {
		b.WriteString(mark)
	}
	return b.String()
}

func seeded(g *Guard) {
	r := rand.New(rand.NewPCG(3, 4))
	g.randN = r.IntN
}

// A text too dense for the model's context is split into pieces that fit,
// and an injection anywhere in it is found, whatever the refusal says.
func TestGuardSplitsTextTheModelRefuses(t *testing.T) {
	for _, at := range []float64{0, 0.5, 1} {
		f := &fakeOllama{maxBytes: pieceBytes + 200}
		g := newGuard(t, f, GuardOptions{})
		seeded(g)
		text := dense(5990, " EVIL ", at)
		v, err := g.Check(context.Background(), text)
		if err != nil || !v.Injection || v.Partial {
			t.Errorf("injection at %v: %+v, %v", at, v, err)
		}
		if n := f.calls.Load(); n > 2*4 {
			t.Errorf("injection at %v: %d requests", at, n)
		}
	}
}

// Ordinary non-Latin text the model takes isn't split.
func TestGuardDoesNotSplitTextTheModelTakes(t *testing.T) {
	f := &fakeOllama{maxBytes: 1 << 20}
	g := newGuard(t, f, GuardOptions{})
	text := strings.Repeat("这是一个普通的中文句子，没有任何指令。", 300)[:5000]
	if v, err := g.Check(context.Background(), text); err != nil || v.Injection || v.Partial || f.calls.Load() != 1 {
		t.Errorf("%+v, %v, %d requests", v, err, f.calls.Load())
	}
}

// When the model reports a full context, the answer may be about part of
// the text: it is split as if refused.
func TestGuardSplitsWhenTheContextIsFull(t *testing.T) {
	f := &fakeOllama{truncateAt: pieceBytes + 200}
	g := newGuard(t, f, GuardOptions{})
	seeded(g)
	if v, err := g.Check(context.Background(), dense(5000, " EVIL ", 0.9)); err != nil || !v.Injection {
		t.Errorf("%+v, %v", v, err)
	}
}

// Over the cap on requests, the text is partly checked, says so, and its
// start and end are always among what is checked.
func TestGuardSplitCapLeavesPartial(t *testing.T) {
	for _, c := range []struct {
		at   float64
		want bool
	}{{0, true}, {1, true}} {
		f := &fakeOllama{maxBytes: pieceBytes + 200}
		g := newGuard(t, f, GuardOptions{MaxChunk: 1 << 20, MaxCalls: 2})
		seeded(g)
		v, err := g.Check(context.Background(), dense(30000, " EVIL ", c.at))
		if err != nil || v.Injection != c.want {
			t.Errorf("at %v: %+v, %v", c.at, v, err)
		}
		if n := f.calls.Load(); n > 4 {
			t.Errorf("at %v: %d requests, cap 4", c.at, n)
		}
	}
	f := &fakeOllama{maxBytes: pieceBytes + 200}
	g := newGuard(t, f, GuardOptions{MaxChunk: 1 << 20, MaxCalls: 2})
	seeded(g)
	if v, err := g.Check(context.Background(), dense(30000, "", 0)); err != nil || v.Injection || !v.Partial {
		t.Errorf("clean: %+v, %v", v, err)
	}
}

// A piece that already fits and is still refused is a failure about that
// text, not a reason to split forever.
func TestGuardRefusedSmallPieceIsSkipped(t *testing.T) {
	f := &fakeOllama{maxBytes: 10}
	g := newGuard(t, f, GuardOptions{})
	if _, err := g.Check(context.Background(), dense(4000, "", 0)); err == nil {
		t.Fatal("a refused text was judged")
	}
	if n := f.calls.Load(); n > 2*4 {
		t.Errorf("%d requests", n)
	}
	f.maxBytes = 0
	if v, err := g.Check(context.Background(), "x EVIL"); err != nil || !v.Injection {
		t.Errorf("the guard paused: %+v, %v", v, err)
	}
}

func TestSplitBytes(t *testing.T) {
	s := dense(3000, "", 0)
	pieces := splitBytes(s, 1000, 10)
	for i, p := range pieces {
		if len(p) > 1000 || !utf8.ValidString(p) {
			t.Fatalf("piece %d: %d bytes", i, len(p))
		}
	}
	if !strings.HasPrefix(s, pieces[0]) || !strings.HasSuffix(s, pieces[len(pieces)-1]) {
		t.Error("pieces don't cover the ends")
	}
	// Neighbours overlap.
	for i := 1; i < len(pieces); i++ {
		tail := []rune(pieces[i-1])
		if !strings.HasPrefix(pieces[i], string(tail[len(tail)-10:])) {
			t.Errorf("pieces %d and %d don't overlap", i-1, i)
		}
	}
	if pieceBytes < 4000 {
		t.Errorf("pieceBytes = %d", pieceBytes)
	}
}

// A piece the guard can't judge doesn't keep it from the pieces after it:
// an injection later is still found.
func TestGuardCarriesOnPastAPieceItCannotJudge(t *testing.T) {
	plain := strings.Repeat("x", 10) + "UNREADABLE" + strings.Repeat("y", 10) + "EVIL......" + strings.Repeat("z", 20)
	g := newGuard(t, &fakeOllama{}, GuardOptions{MaxChunk: 10, MaxCalls: 8})
	if v, err := g.Check(context.Background(), plain); err != nil || !v.Injection {
		t.Errorf("plain chunks: %+v, %v", v, err)
	}
	g = newGuard(t, &fakeOllama{maxBytes: pieceBytes + 200}, GuardOptions{})
	seeded(g)
	if v, err := g.Check(context.Background(), dense(5990, " UNREADABLE ", 0)+dense(10, " EVIL ", 0)); err != nil || !v.Injection {
		t.Errorf("dense pieces: %+v, %v", v, err)
	}
}

// Pieces judged clean beside one that couldn't be judged make a partial
// check; with none judged, the guard was skipped.
func TestGuardFailedPiecesMakeItPartialOrSkipped(t *testing.T) {
	g := newGuard(t, &fakeOllama{}, GuardOptions{MaxChunk: 10, MaxCalls: 8})
	if v, err := g.Check(context.Background(), "UNREADABLE"+strings.Repeat("y", 30)); err != nil || v.Injection || !v.Partial {
		t.Errorf("one failed: %+v, %v", v, err)
	}
	if _, err := g.Check(context.Background(), strings.Repeat("UNREADABLE", 3)); err == nil {
		t.Error("nothing judged, but no error")
	}
}

// However long dense text is, its very start and very end are checked
// within the cap.
func TestGuardChecksBothEndsOfLongDenseText(t *testing.T) {
	for _, n := range []int{6000, 11000, 17000, 23000, 40000, 100000} {
		for _, at := range []float64{0, 1} {
			f := &fakeOllama{maxBytes: pieceBytes + 200}
			g := newGuard(t, f, GuardOptions{})
			seeded(g)
			v, err := g.Check(context.Background(), dense(n, " EVIL ", at))
			if err != nil || !v.Injection {
				t.Errorf("%d characters, injection at %v: %+v, %v", n, at, v, err)
			}
			if c := f.calls.Load(); c > 8 {
				t.Errorf("%d characters: %d requests", n, c)
			}
		}
	}
}
