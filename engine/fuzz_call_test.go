package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/blashkar/portcullis/internal/redact"
)

const fuzzCallPolicy = `
pins: {disabled: true}
scan: {tools: off}
policy:
  rules:
    - name: no-etc
      tool: read_file
      when: args.path.startsWith("/etc")
      action: deny
    - name: never
      tool: drop_table
      action: deny
    - name: writes
      tool: write_file
      action: require_approval
`

// FuzzCheckCall feeds CheckCall a caller's arguments: any JSON object.
// It must never panic; a call a deny rule matches, or one that needs an
// approval nobody can give, must never be allowed; an allowed call
// forwards exactly the arguments it was given; and what it keeps for the
// host's record is redacted, valid UTF-8 and within maxRecordArgs.
func FuzzCheckCall(f *testing.F) {
	const token = "ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2"
	for _, s := range []struct {
		tool uint8
		args string
	}{
		{0, `{"path":"/workspace/a"}`},
		{0, `{"path":"/etc/passwd"}`},
		{0, `{"path":7}`},
		{0, `{}`},
		{1, `{"table":"users"}`},
		{2, `{"path":"/workspace/a","content":"` + token + `"}`},
		{3, `{"n":9007199254740993,"x":0.1000000000000000055511151231257827,"t":"` + token + `"}`},
		{3, `{"deep":{"a":[1,{"b":"` + strings.Repeat("é", 100) + `"}]}}`},
		{3, `{"big":"` + strings.Repeat("é", maxRecordArgs) + `"}`}, // over the record's cap, cut inside a character
	} {
		f.Add(s.tool, []byte(s.args))
	}
	e := newEngine(f, fuzzCallPolicy, Options{})
	r := redact.New()
	tools := []string{"read_file", "drop_table", "write_file", "other"}
	f.Fuzz(func(t *testing.T, tool uint8, data []byte) {
		var args map[string]any
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if dec.Decode(&args) != nil {
			return
		}
		name := tools[int(tool)%len(tools)]
		d := e.CheckCall(context.Background(), Call{Server: "s", Tool: name, Args: args})

		path, _ := args["path"].(string)
		mustDeny := name == "drop_table" || name == "write_file" || (name == "read_file" && strings.HasPrefix(path, "/etc"))
		if mustDeny && d.Allowed {
			t.Errorf("%s %s allowed: %+v", name, data, d)
		}
		if d.Allowed {
			var got map[string]any
			if len(args) > 0 || d.Forward != nil {
				fd := json.NewDecoder(bytes.NewReader(d.Forward))
				fd.UseNumber()
				if err := fd.Decode(&got); err != nil {
					t.Fatalf("Forward %s: %v", d.Forward, err)
				}
			}
			if len(args) > 0 && !reflect.DeepEqual(got, args) {
				t.Errorf("forwarded %s, given %s", d.Forward, data)
			}
		} else if d.Forward != nil || d.Error == nil {
			t.Errorf("a refused call: %+v", d)
		}
		if len(d.Args) > maxRecordArgs+len("…[truncated]") || !utf8.ValidString(d.Args) {
			t.Errorf("Args: %d bytes, valid UTF-8 %v", len(d.Args), utf8.ValidString(d.Args))
		}
		if _, c := r.String(d.Args); c != nil {
			t.Errorf("Args holds a secret: %s", d.Args)
		}
	})
}
