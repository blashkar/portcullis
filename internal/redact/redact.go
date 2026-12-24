// Package redact removes secrets from text before it reaches the model.
//
// A tool result goes into the model's context, and from there into logs,
// transcripts and, for a cloud model, someone else's servers. A file or
// command output that happens to contain a key shouldn't carry it along.
// Each secret is replaced by a marker naming its kind:
// "[REDACTED:github_token]".
package redact

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Rule is one kind of secret.
type Rule struct {
	Name string
	// Pattern matches the secret. If it has a group named "secret", only
	// that part is replaced, so "password: hunter22" keeps its label.
	Pattern *regexp.Regexp
}

// DefaultRules are the secrets redacted out of the box. They favor
// formats with a distinctive shape, which rarely match anything else.
var DefaultRules = []Rule{
	{"private_key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----|\z)`)},
	{"aws_access_key", regexp.MustCompile(`\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)},
	{"aws_secret_key", regexp.MustCompile(`(?i)aws_?secret_?(access_?)?key["']?\s*[:=]\s*["']?(?P<secret>[A-Za-z0-9/+=]{40})\b`)},
	{"github_token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b`)},
	{"gitlab_token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`)},
	{"anthropic_key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}`)},
	{"openai_key", regexp.MustCompile(`\bsk-(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}|\bsk-proj-[A-Za-z0-9_-]{40,}`)},
	{"slack_token", regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`)},
	{"stripe_key", regexp.MustCompile(`\b(sk|rk)_(live|test)_[A-Za-z0-9]{20,}\b`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{"url_password", regexp.MustCompile(`\b[a-z][a-z0-9+.-]*://[^\s:/@]+:(?P<secret>[^\s@/]{3,})@`)},
	// key = value pairs whose key says it's a secret. The value must be at
	// least 8 characters with no spaces, which skips prose like "the
	// password is required".
	{"secret_assignment", regexp.MustCompile(`(?i)\b[\w.-]*(password|passwd|pwd|secret|api_?key|access_?key|auth_?token|access_?token|client_?secret|private_?key)["']?\s*[:=]\s*["']?(?P<secret>[^\s"',;]{8,})`)},
}

// Redactor applies a set of rules. It is safe for concurrent use.
type Redactor struct {
	rules []Rule
}

// New returns a Redactor with the default rules followed by extra ones.
func New(extra ...Rule) *Redactor {
	return &Redactor{rules: append(slices.Clone(DefaultRules), extra...)}
}

// Counts records the distinct secrets redacted, by kind. The same secret
// redacted in two places, such as a tool result's text and its structured
// copy, counts once. Only hashes are kept, never the secrets.
type Counts map[string]map[[32]byte]bool

func (c Counts) add(kind, secret string) {
	if c[kind] == nil {
		c[kind] = map[[32]byte]bool{}
	}
	c[kind][sha256.Sum256([]byte(secret))] = true
}

// N returns the number of distinct secrets of a kind.
func (c Counts) N(kind string) int {
	return len(c[kind])
}

func (c Counts) String() string {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(c)) {
		if n := len(c[k]); n == 1 {
			parts = append(parts, k)
		} else {
			parts = append(parts, fmt.Sprintf("%s×%d", k, n))
		}
	}
	return strings.Join(parts, ", ")
}

// Add adds other's secrets to c.
func (c Counts) Add(other Counts) {
	for k, set := range other {
		if c[k] == nil {
			c[k] = map[[32]byte]bool{}
		}
		maps.Copy(c[k], set)
	}
}

// String redacts s and counts what it replaced. Rules run in order, so a
// private key is replaced whole before a later rule can match inside it.
func (r *Redactor) String(s string) (string, Counts) {
	if r == nil {
		return s, nil
	}
	var counts Counts
	for _, rule := range r.rules {
		secret := rule.Pattern.SubexpIndex("secret")
		marker := "[REDACTED:" + rule.Name + "]"
		s = rule.Pattern.ReplaceAllStringFunc(s, func(m string) string {
			// Replace only the secret group if there is one, keeping the
			// label around it.
			start, end := 0, len(m)
			if secret >= 0 {
				if sub := rule.Pattern.FindStringSubmatchIndex(m); sub != nil && sub[2*secret] >= 0 {
					start, end = sub[2*secret], sub[2*secret+1]
				}
			}
			if strings.HasPrefix(m[start:], "[REDACTED:") {
				return m // an earlier rule got it
			}
			if counts == nil {
				counts = Counts{}
			}
			counts.add(rule.Name, m[start:end])
			return m[:start] + marker + m[end:]
		})
	}
	return s, counts
}

// underKey redacts s as the value of key k: each rule runs over the pair
// as "k: s", the way it would read in text, and whatever part of a match
// falls in the value is replaced. A match that lies wholly in the key is
// left to the key's own redaction. s has been redacted on its own already.
func (r *Redactor) underKey(k, s string, counts Counts) string {
	prefix := k + ": "
	var found Counts
	for _, rule := range r.rules {
		secret := rule.Pattern.SubexpIndex("secret")
		marker := "[REDACTED:" + rule.Name + "]"
		var b strings.Builder
		last := 0 // in s
		for _, m := range rule.Pattern.FindAllStringSubmatchIndex(prefix+s, -1) {
			start, end := m[0], m[1]
			if secret >= 0 && m[2*secret] >= 0 {
				start, end = m[2*secret], m[2*secret+1]
			}
			start = max(start-len(prefix), last)
			end -= len(prefix)
			if end <= start || strings.HasPrefix(s[start:], "[REDACTED:") {
				continue
			}
			if found == nil {
				found = Counts{}
			}
			found.add(rule.Name, s[start:end])
			b.WriteString(s[last:start])
			b.WriteString(marker)
			last = end
		}
		if last > 0 {
			b.WriteString(s[last:])
			s = b.String()
		}
	}
	counts.Add(found)
	return s
}

// underKeyJSON redacts s as the value of key k the way the pair reads in
// JSON text, "k":"s" or "k": "s", for rules written against that, such as
// ones that need the quotes; quoted is false for a number, which JSON
// doesn't quote. Only rules added to the defaults run here: the defaults
// take their quotes as optional, so the "k: s" form covers them, with one
// exception, accepted to keep ordinary multi-line text cheap: a value
// with a tab or line break in it, which JSON writes as \t or \n, can be
// redacted in the JSON text where the real character ends the match in
// the value. A match is
// mapped back from the JSON-encoded value to s; one that ends inside an
// escape covers the whole character.
func (r *Redactor) underKeyJSON(k, s string, quoted bool, counts Counts) string {
	extra := r.rules[min(len(DefaultRules), len(r.rules)):]
	if len(extra) == 0 {
		return s
	}
	// The pair as compact JSON writes it, "k":"v", and as pretty-printed
	// JSON does, "k": "v"; the second only if the first didn't match.
	compact := `"` + escapeJSON(k) + `":`
	quote := ""
	if quoted {
		quote = `"`
	}
	var found Counts
	enc := escapeJSON(s)
	for _, rule := range extra {
		if !quoted {
			enc = s
		}
		var prefix string
		var ms [][]int
		for _, sep := range []string{"", " "} {
			prefix = compact + sep + quote
			if ms = rule.Pattern.FindAllStringSubmatchIndex(prefix+enc+quote, -1); ms != nil {
				break
			}
		}
		if ms == nil {
			continue
		}
		walk := newWalker(s, enc)
		secret := rule.Pattern.SubexpIndex("secret")
		marker := "[REDACTED:" + rule.Name + "]"
		var b strings.Builder
		last := 0 // in s
		for _, m := range ms {
			start, end := m[0], m[1]
			if secret >= 0 && m[2*secret] >= 0 {
				start, end = m[2*secret], m[2*secret+1]
			}
			start = max(start-len(prefix), 0)
			end = min(end-len(prefix), len(enc))
			if end <= start {
				continue
			}
			// The bytes of s whose encoding the match touches.
			from, to := walk.span(start, end)
			from = max(from, last)
			if to <= from || strings.HasPrefix(s[from:], "[REDACTED:") {
				continue
			}
			if found == nil {
				found = Counts{}
			}
			found.add(rule.Name, s[from:to])
			b.WriteString(s[last:from])
			b.WriteString(marker)
			last = to
		}
		if last > 0 {
			b.WriteString(s[last:])
			s = b.String()
			enc = escapeJSON(s)
		}
	}
	counts.Add(found)
	return s
}

// escapeJSON returns s as the inside of a JSON string, as encoders commonly
// write it: quotes, backslashes and control characters escaped, bytes that
// aren't UTF-8 as U+FFFD, and nothing else, HTML characters included.
// Go's encoder also escapes <, > and & by default (as \u003c and so on);
// that isn't mirrored. Most
// strings need no escaping and are returned as they are.
func escapeJSON(s string) string {
	plain := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == '"' || c == '\\' || c >= utf8.RuneSelf {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		b.WriteString(escapeRune(r, n))
		i += n
	}
	return b.String()
}

func escapeRune(r rune, n int) string {
	switch {
	case r == utf8.RuneError && n == 1:
		return "\\ufffd"
	case r == '"':
		return `\"`
	case r == '\\':
		return `\\`
	case r == '\n':
		return `\n`
	case r == '\r':
		return `\r`
	case r == '\t':
		return `\t`
	case r < 0x20, r == 0x2028, r == 0x2029:
		return fmt.Sprintf(`\u%04x`, r)
	}
	return string(r)
}

// walker maps spans of enc, s encoded by escapeJSON, back to s. Matches
// come in order and don't overlap, so it walks s once alongside them,
// adding up encoded lengths, rather than keeping a table.
type walker struct {
	s     string
	plain bool // enc is s: positions are the same
	i     int  // a byte of s, at the start of a character
	pos   int  // where it starts in enc
}

func newWalker(s, enc string) *walker {
	return &walker{s: s, plain: s == enc}
}

// span returns the bytes of s, [from, to), whose encodings the span
// [start, end) of enc touches, whole characters. Spans must come in
// order.
func (w *walker) span(start, end int) (from, to int) {
	if w.plain {
		return start, end
	}
	for w.i < len(w.s) {
		r, n := utf8.DecodeRuneInString(w.s[w.i:])
		size := len(escapeRune(r, n))
		if w.pos+size > start {
			break
		}
		w.pos += size
		w.i += n
	}
	from = w.i
	for w.i < len(w.s) && w.pos < end {
		r, n := utf8.DecodeRuneInString(w.s[w.i:])
		w.pos += len(escapeRune(r, n))
		w.i += n
	}
	return from, w.i
}

// number returns the JSON text of a number, or "" if x isn't one.
func number(x any) string {
	switch n := x.(type) {
	case float64:
		return strconv.FormatFloat(n, 'f', -1, 64)
	case json.Number:
		return n.String()
	}
	return ""
}

// Value redacts every string in a decoded JSON value, map keys included,
// in place where it can, and returns the result.
func (r *Redactor) Value(v any, counts Counts) any {
	switch v := v.(type) {
	case string:
		out, c := r.String(v)
		counts.Add(c)
		return out
	case map[string]any:
		// Keys reach the model too. Collect the renames first: changing
		// keys while ranging over the map could visit one twice.
		renames := map[string]string{}
		for k, x := range v {
			v[k] = r.Value(x, counts)
			// A value under a key is redacted as the pair would be in
			// text. A number that matches becomes the marker string.
			if str, ok := v[k].(string); ok {
				v[k] = r.underKeyJSON(k, r.underKey(k, str, counts), true, counts)
			} else if n := number(x); n != "" {
				if out := r.underKeyJSON(k, r.underKey(k, n, counts), false, counts); out != n {
					v[k] = out
				}
			}
			if out, c := r.String(k); out != k {
				counts.Add(c)
				renames[k] = out
			}
		}
		for _, k := range slices.Sorted(maps.Keys(renames)) {
			out := renames[k]
			// Two secrets can redact to the same key; keep both values.
			for n := 2; ; n++ {
				if _, taken := v[out]; !taken {
					break
				}
				out = fmt.Sprintf("%s#%d", renames[k], n)
			}
			v[out] = v[k]
			delete(v, k)
		}
		return v
	case []any:
		for i, x := range v {
			v[i] = r.Value(x, counts)
		}
		return v
	default:
		return v
	}
}
