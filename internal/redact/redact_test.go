package redact

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// The fake secrets are built at run time, so the source has nothing that
// looks like a real key to secret scanners.
var (
	awsKey    = "AKIA" + strings.Repeat("Q7", 8)
	awsSecret = strings.Repeat("wJalrXUtnFEMIK7MDENGbPxRfiCY", 2)[:40]
	ghToken   = "ghp_" + strings.Repeat("a1B2", 9)
	ghPAT     = "github_pat_" + strings.Repeat("11ABCDEFG0", 7)
	antKey    = "sk-ant-api03-" + strings.Repeat("x9", 20)
	slack     = "xoxb-" + "1234567890-abcdefghij"
	stripe    = "sk_" + "live_" + strings.Repeat("4eC39HqLyjWD", 2)
	google    = "AIza" + strings.Repeat("SyD-9", 7)
	jwt       = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	pemKey    = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nQyNTUxOQAAACD\n-----END OPENSSH " + "PRIVATE KEY-----"
)

func TestRedacts(t *testing.T) {
	tests := []struct {
		name, in, want string
		kind           string
	}{
		{"aws access key", "key id " + awsKey + " in use", "key id [REDACTED:aws_access_key] in use", "aws_access_key"},
		{"aws secret", "aws_secret_access_key = " + awsSecret, "aws_secret_access_key = [REDACTED:aws_secret_key]", "aws_secret_key"},
		{"github token", "token: " + ghToken, "token: [REDACTED:github_token]", "github_token"},
		{"github pat", ghPAT, "[REDACTED:github_token]", "github_token"},
		{"anthropic", "ANTHROPIC_API_KEY=" + antKey, "ANTHROPIC_API_KEY=[REDACTED:anthropic_key]", "anthropic_key"},
		{"slack", slack, "[REDACTED:slack_token]", "slack_token"},
		{"stripe", stripe, "[REDACTED:stripe_key]", "stripe_key"},
		{"google", "key=" + google + "&q=1", "key=[REDACTED:google_api_key]&q=1", "google_api_key"},
		{"jwt", "Authorization: Bearer " + jwt, "Authorization: Bearer [REDACTED:jwt]", "jwt"},
		{"private key", "before\n" + pemKey + "\nafter", "before\n[REDACTED:private_key]\nafter", "private_key"},
		{"truncated private key", "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow", "[REDACTED:private_key]", "private_key"},
		{"url password", "postgres://app:s3cr3t-pw@db.internal:5432/x", "postgres://app:[REDACTED:url_password]@db.internal:5432/x", "url_password"},
		{"assignment", `DB_PASSWORD="correct-horse-battery"`, `DB_PASSWORD="[REDACTED:secret_assignment]"`, "secret_assignment"},
		{"json field", `{"client_secret": "abc123def456"}`, `{"client_secret": "[REDACTED:secret_assignment]"}`, "secret_assignment"},
	}
	r := New()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, counts := r.String(tt.in)
			if got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
			if counts.N(tt.kind) != 1 || len(counts) != 1 {
				t.Errorf("counts = %v, want one %s", counts, tt.kind)
			}
		})
	}
}

func TestLeavesOrdinaryTextAlone(t *testing.T) {
	r := New()
	for _, s := range []string{
		"The password is required and must be at least 8 characters.",
		"commit 6c7ff1a160994505f47f376016a033b87376a77c",
		"sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"https://example.com/path?page=2",
		"token_count: 123456789",
		"# Demo project\n\nA made-up project for trying portcullis.",
		"secret = short",
	} {
		if got, counts := r.String(s); got != s || counts != nil {
			t.Errorf("%q became %q (%v)", s, got, counts)
		}
	}
}

func TestNoDoubleRedaction(t *testing.T) {
	// The AWS rule takes the value first; the generic assignment rule then
	// sees a marker, not a secret.
	got, counts := New().String("aws_secret_access_key=" + awsSecret + "\napi_key=" + awsKey)
	if got != "aws_secret_access_key=[REDACTED:aws_secret_key]\napi_key=[REDACTED:aws_access_key]" {
		t.Errorf("got %q", got)
	}
	if counts.String() != "aws_access_key, aws_secret_key" {
		t.Errorf("counts = %v", counts)
	}
}

func TestExtraRules(t *testing.T) {
	r := New(Rule{Name: "internal_token", Pattern: regexp.MustCompile(`itk_[a-z0-9]{8}`)})
	got, counts := r.String("itk_abcd1234 and itk_efgh5678")
	if got != "[REDACTED:internal_token] and [REDACTED:internal_token]" || counts.String() != "internal_token×2" {
		t.Errorf("got %q, %v", got, counts)
	}
}

func TestDistinctSecretsCount(t *testing.T) {
	r := New()
	counts := Counts{}
	for _, s := range []string{"a " + ghToken, "b " + ghToken, "c " + strings.Replace(ghToken, "a1", "z9", 1)} {
		_, c := r.String(s)
		counts.Add(c)
	}
	if counts.String() != "github_token×2" {
		t.Errorf("counts = %v, want two distinct tokens", counts)
	}
}

func TestValue(t *testing.T) {
	v := map[string]any{"env": []any{"HOME=/root", "GH=" + ghToken}, "n": 3.0, "nested": map[string]any{"k": jwt}}
	counts := Counts{}
	New().Value(v, counts)
	if v["env"].([]any)[1] != "GH=[REDACTED:github_token]" || v["nested"].(map[string]any)["k"] != "[REDACTED:jwt]" || v["n"] != 3.0 {
		t.Errorf("value = %v", v)
	}
	if counts.String() != "github_token, jwt" {
		t.Errorf("counts = %v", counts)
	}
}

// Keys reach the model too, and a server can use a secret as one.
func TestValueRedactsKeys(t *testing.T) {
	v := map[string]any{ghToken: "repo", "plain": map[string]any{"GH=" + ghToken: 1.0}}
	counts := Counts{}
	New().Value(v, counts)
	if v["[REDACTED:github_token]"] != "repo" || v["plain"].(map[string]any)["GH=[REDACTED:github_token]"] != 1.0 || len(v) != 2 {
		t.Errorf("value = %v", v)
	}
	if counts.String() != "github_token" {
		t.Errorf("counts = %v", counts)
	}

	// Two secrets that redact to the same key both keep their values.
	other := "ghp_" + strings.Repeat("z9Y8", 9)
	v = map[string]any{ghToken: "a", other: "b"}
	New().Value(v, Counts{})
	if len(v) != 2 || v["[REDACTED:github_token]"] == nil || v["[REDACTED:github_token]#2"] == nil {
		t.Errorf("value = %v", v)
	}
}

// A string under a key is redacted as the same pair would be in text, so
// {"password": "..."} in structured content agrees with its text copy.
// Custom rules that need the key count too.
func TestValueUsesTheKeyAsContext(t *testing.T) {
	r := New(Rule{Name: "deploy_token", Pattern: regexp.MustCompile(`(?i)deploy_token["']?\s*[:=]\s*["']?(?P<secret>[a-z0-9]{6,})`)})
	cases := []struct {
		key, value string
		redacted   bool
	}{
		{"password", "hunter2hunter2", true},
		{"db.password", "hunter2hunter2", true},
		{"client_secret", "c0ffeec0ffee", true},
		{"aws_secret_access_key", awsSecret, true},
		{"deploy_token", "abc123", true},
		{"password", "short", false},                   // under 8 characters
		{"password", "is required here", false},        // prose
		{"passwords", "hunter2hunter2", false},         // not the key the text rule names
		{"note", "hunter2hunter2", false},              // no secret key
		{"password", "[REDACTED:github_token]", false}, // already redacted
	}
	for _, c := range cases {
		m := map[string]any{c.key: c.value}
		b, _ := json.Marshal(m)
		text, _ := r.String(string(b))
		counts := Counts{}
		r.Value(m, counts)
		got := m[c.key].(string)
		if (got != c.value) != c.redacted || strings.Contains(text, c.value) != !c.redacted {
			t.Errorf("%s=%q: value %q, text %s", c.key, c.value, got, text)
		}
		if c.redacted && len(counts) == 0 {
			t.Errorf("%s: not counted", c.key)
		}
	}
	// Nested, and in a list of objects.
	v := map[string]any{"db": map[string]any{"password": "hunter2hunter2"}, "users": []any{map[string]any{"api_key": "k3yk3yk3yk3y"}}}
	r.Value(v, Counts{})
	if b, _ := json.Marshal(v); strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "k3yk3y") {
		t.Errorf("nested: %s", b)
	}
}

func TestNilRedactor(t *testing.T) {
	var r *Redactor
	if got, c := r.String(ghToken); got != ghToken || c != nil {
		t.Error("a nil Redactor changed its input")
	}
}

func FuzzRedact(f *testing.F) {
	for _, s := range []string{ghToken, pemKey, "password=" + awsSecret, "x://u:p@h", "[REDACTED:jwt]"} {
		f.Add(s)
	}
	r := New()
	f.Fuzz(func(t *testing.T, s string) {
		once, _ := r.String(s)
		// Redacting is idempotent: nothing in the output looks like a secret.
		if twice, c := r.String(once); twice != once || c != nil {
			t.Errorf("%q -> %q -> %q (%v)", s, once, twice, c)
		}
	})
}

// A rule without a secret group, a key that holds a secret itself, and
// numbers: the value is still redacted as its text form is.
func TestValueUnderKeyOtherForms(t *testing.T) {
	r := New(Rule{Name: "acme", Pattern: regexp.MustCompile(`(?i)acme_code["']?\s*[:=]\s*["']?\w{6,}`)})
	m := map[string]any{"acme_code": "zx81qq77"}
	r.Value(m, Counts{})
	if m["acme_code"] != "[REDACTED:acme]" {
		t.Errorf("rule without a secret group: %v", m)
	}

	m = map[string]any{ghToken + ".password": "hunter2hunter2"}
	counts := Counts{}
	r.Value(m, counts)
	if b, _ := json.Marshal(m); strings.Contains(string(b), "hunter2") || strings.Contains(string(b), ghToken) {
		t.Errorf("secret in the key: %s", b)
	}
	// Each secret counts once, though the key's token is matched both on
	// its own and in the pair.
	if counts.String() != "github_token, secret_assignment" {
		t.Errorf("counts = %v", counts)
	}

	for _, n := range []any{12345678901.0, json.Number("12345678901")} {
		m := map[string]any{"password": n, "count": n}
		r.Value(m, Counts{})
		if m["password"] != "[REDACTED:secret_assignment]" || m["count"] != n {
			t.Errorf("number %T: %v", n, m)
		}
	}
	m = map[string]any{"password": 1234.0} // under 8 characters
	r.Value(m, Counts{})
	if m["password"] != 1234.0 {
		t.Errorf("short number: %v", m)
	}
}

// Quotes and escapes in a value don't stop it being redacted.
func TestValueUnderKeyWithQuotes(t *testing.T) {
	m := map[string]any{"password": `hunter2\\hunter2`, "api_key": `'k3yk3yk3yk3y'`}
	New().Value(m, Counts{})
	if b, _ := json.Marshal(m); strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "k3yk3y") {
		t.Errorf("value = %s", b)
	}
}

// A value that a rule redacts in "key: value" text is never left whole in
// structured form.
func FuzzValueUnderKey(f *testing.F) {
	for _, c := range [][2]string{{"password", "hunter2hunter2"}, {"acme_code", "zx81qq77"}, {ghToken + ".pwd", "x"}, {"api-key", "'k3yk3yk3yk3y'"}, {"note", "GH=" + ghToken}} {
		f.Add(c[0], c[1])
	}
	r := New(Rule{Name: "acme", Pattern: regexp.MustCompile(`(?i)acme_code["']?\s*[:=]\s*["']?\w{6,}`)})
	f.Fuzz(func(t *testing.T, k, s string) {
		if s == "" || strings.Contains(k, s) {
			return
		}
		text, _ := r.String(k + ": " + s)
		if strings.HasSuffix(text, ": "+s) {
			return // not redacted in text either
		}
		m := map[string]any{k: s}
		r.Value(m, Counts{})
		for _, v := range m {
			if v == s {
				t.Errorf("%q: %q left whole; text %q", k, s, text)
			}
		}
	})
}
