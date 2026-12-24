package pin

import (
	"os/exec"
	"strings"
	"testing"
)

// A suggested command quotes a key so a shell passes it as one argument,
// and isn't suggested at all for a key with characters a person can't see.
func TestShellArg(t *testing.T) {
	for _, key := range []string{
		"fs__read", "resource@docs:notes://a b", "fs__x; touch pwned", "fs__$(touch pwned)",
		"fs__`touch pwned`", `fs__'quoted'"too"`, "fs__x|y&z>w", "fs__ünïcode",
	} {
		arg, ok := ShellArg(key)
		if !ok {
			t.Errorf("%q: no command", key)
			continue
		}
		out, err := exec.Command("sh", "-c", "printf %s "+arg).Output()
		if err != nil || string(out) != key {
			t.Errorf("%q: shell read %q (%v) from %s", key, out, err, arg)
		}
	}
	for _, key := range []string{"", "fs__x\ntouch pwned", "fs__x\rx", "fs__\u200bx", "fs__\u202ex", "fs__\x1b[31m", "fs__\u00a0x"} {
		if arg, ok := ShellArg(key); ok {
			t.Errorf("%q: suggested %s", key, arg)
		}
	}
}

func TestSplitApproval(t *testing.T) {
	h := "sha256:" + strings.Repeat("ab", 32)
	for arg, want := range map[string][2]string{
		"fs__read@" + h:                    {"fs__read", h},
		"resource@docs:notes://a@" + h:     {"resource@docs:notes://a", h},
		"resource@docs:notes://a":          {"resource@docs:notes://a", ""},
		"resource@docs:mailto:x@y.example": {"resource@docs:mailto:x@y.example", ""},
		"fs__read@sha256:short":            {"fs__read@sha256:short", ""},
		"@" + h:                            {"@" + h, ""},
	} {
		if k, got := SplitApproval(arg); k != want[0] || got != want[1] {
			t.Errorf("%q: %q, %q", arg, k, got)
		}
	}
}
