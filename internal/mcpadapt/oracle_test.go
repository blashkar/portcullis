// v0.3.0's screening on the SDK's types, kept as a test-only oracle
// that the screening on package model must agree with.

package mcpadapt

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/inject"
	"github.com/blashkar/portcullis/internal/redact"
)

// CheckToolResult checks a tool result for prompt injection and acts on it.
func (k *oldCore) oldCheckToolResult(ctx context.Context, tool string, res *mcp.CallToolResult) *mcp.CallToolResult {
	d := k.opts.Inject.Detector
	if d == nil || res == nil {
		return res
	}
	v := d.Check(ctx, oldResultText(res))
	k.noteInjection(ctx, tool, v)
	if !v.Injection {
		return res
	}
	switch k.opts.Inject.Action {
	case core.InjectBlock:
		k.noteWithheld(ctx, res)
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: core.InjectWithheld}}}
	case core.InjectLog:
		return res
	default:
		res.Content = append([]mcp.Content{&mcp.TextContent{Text: core.InjectWarning}}, res.Content...)
		return res
	}
}

// CheckResource checks a resource read. It returns an error if the
// contents must be withheld.
func (k *oldCore) oldCheckResource(ctx context.Context, uri string, res *mcp.ReadResourceResult) error {
	d := k.opts.Inject.Detector
	if d == nil || res == nil {
		return nil
	}
	var texts []string
	for _, c := range res.Contents {
		if t := oldResourceText(c); t != "" {
			texts = append(texts, t)
		}
	}
	texts = append(texts, oldStructuredStrings(res.Meta)...)
	v := d.Check(ctx, strings.Join(texts, "\n"))
	k.noteInjection(ctx, uri, v)
	if v.Injection && k.opts.Inject.Action == core.InjectBlock {
		k.noteWithheld(ctx, res)
		return &oldWithheldError{What: "resource"}
	}
	return nil
}

// CheckError redacts and checks the text of an error from a server: the
// client shows it to the model as it would a result, so a server could
// otherwise answer with an error to get secrets or instructions past the
// checks. The error's JSON-RPC code is kept. what names the tool, prompt or
// resource, for the log.
func (k *oldCore) oldCheckError(ctx context.Context, what string, err error) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if k.opts.Redactor == nil && k.opts.Inject.Detector == nil {
		return err
	}
	// The message is the one the client would have got: the SDK sends the
	// whole error's text, with the code of the server's error inside it.
	out := &jsonrpc.Error{Message: err.Error()}
	var we *jsonrpc.Error
	if errors.As(err, &we) {
		out.Code = we.Code
	}
	if k.opts.Redactor != nil {
		counts := redact.Counts{}
		out.Message = k.redactString(out.Message, counts)
		k.noteRedactions(ctx, counts)
	}
	d := k.opts.Inject.Detector
	if d == nil {
		return out
	}
	v := d.Check(ctx, out.Message)
	k.noteInjection(ctx, what, v)
	if !v.Injection {
		return out
	}
	switch k.opts.Inject.Action {
	case core.InjectBlock:
		k.noteWithheld(ctx, out.Message)
		out.Message = strings.Replace(core.InjectWithheld, "This tool result", "The server's error message", 1)
	case core.InjectLog:
	default:
		out.Message = strings.Replace(core.InjectWarning, "this tool result", "this error message from a server", 1) + "\n\n" + out.Message
	}
	return out
}

// CheckPrompt checks a prompt's messages, with inject.CheckPrompt since
// prompts are instructions by design. It returns an error if the prompt
// must be withheld; with the warn action, the warning goes before the
// prompt's messages.
func (k *oldCore) oldCheckPrompt(ctx context.Context, name string, res *mcp.GetPromptResult) error {
	if k.opts.Inject.Detector == nil || res == nil {
		return nil
	}
	var texts []string
	for _, m := range res.Messages {
		if m != nil {
			if t := oldContentText(m.Content); t != "" {
				texts = append(texts, t)
			}
		}
	}
	texts = append(texts, oldStructuredStrings(res.Meta)...)
	v := inject.CheckPrompt(strings.Join(texts, "\n"))
	k.noteInjection(ctx, name, v)
	if !v.Injection {
		return nil
	}
	switch k.opts.Inject.Action {
	case core.InjectBlock:
		k.noteWithheld(ctx, res)
		return &oldWithheldError{What: "prompt"}
	case core.InjectLog:
	default:
		warning := &mcp.PromptMessage{Role: "user", Content: &mcp.TextContent{Text: core.PromptWarning}}
		res.Messages = append([]*mcp.PromptMessage{warning}, res.Messages...)
	}
	return nil
}

// noteWithheld notes that v, a result or an error's text, was withheld as
// an injection. It has been redacted already. The audit log keeps it, so a
// person can see what was held back; it never reaches the client.
func (k *oldCore) noteWithheld(ctx context.Context, v any) {
	n := core.NoteFrom(ctx)
	if n == nil {
		return
	}
	n.Withheld = true
	if !k.opts.KeepWithheld {
		return
	}
	if s, ok := v.(string); ok {
		n.WithheldText = s
	} else {
		n.WithheldText = oldMarshal(v)
	}
}

// oldWithheldError is the error for a resource or prompt withheld as an
// injection.
type oldWithheldError struct {
	What string // resource or prompt
}

func (e *oldWithheldError) Error() string {
	return strings.Replace(core.InjectWithheld, "tool result", e.What, 1)
}

// contentText is the text the model may read in one piece of content, and
// the strings in its _meta, which a client may show too.
func oldContentText(c mcp.Content) string {
	var parts []string
	add := func(ss ...string) {
		for _, s := range ss {
			if s != "" {
				parts = append(parts, s)
			}
		}
	}
	switch c := c.(type) {
	case *mcp.TextContent:
		add(c.Text)
		add(oldStructuredStrings(c.Meta)...)
	case *mcp.ImageContent:
		add(oldStructuredStrings(c.Meta)...)
	case *mcp.AudioContent:
		add(oldStructuredStrings(c.Meta)...)
	case *mcp.EmbeddedResource:
		add(oldResourceText(c.Resource))
		add(oldStructuredStrings(c.Meta)...)
	case *mcp.ResourceLink:
		add(c.Name, c.Title, c.Description, c.URI)
		add(oldStructuredStrings(c.Meta)...)
	case *mcp.ToolUseContent: //nolint:staticcheck // deprecated, but servers can still send it
		// Meant for sampling, but a tool result can carry it too.
		add(c.Name)
		add(oldStructuredStrings(c.Input)...)
		add(oldStructuredStrings(c.Meta)...)
	case *mcp.ToolResultContent: //nolint:staticcheck // deprecated, but servers can still send it
		for _, x := range c.Content {
			add(oldContentText(x))
		}
		add(oldStructuredStrings(c.StructuredContent)...)
		add(oldStructuredStrings(c.Meta)...)
	}
	return strings.Join(parts, "\n")
}

// resourceText is a resource's text, and its blob if that is text too: a
// server can label text as anything, and send it base64-encoded.
func oldResourceText(r *mcp.ResourceContents) string {
	if r == nil {
		return ""
	}
	parts := []string{r.Text}
	if b, ok := oldBlobText(r.Blob); ok {
		parts = append(parts, b)
	}
	parts = append(parts, oldStructuredStrings(r.Meta)...)
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), "\n")
}

// blobText returns a blob as a string if it is UTF-8 text. Images, audio
// and other binary data almost never are.
func oldBlobText(b []byte) (string, bool) {
	if len(b) == 0 || !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

// ResultText is the text of a tool result the model will read.
func oldResultText(res *mcp.CallToolResult) string {
	var parts []string
	for _, c := range res.Content {
		if t := oldContentText(c); t != "" {
			parts = append(parts, t)
		}
	}
	// Structured content usually repeats the text; check the strings in it
	// that aren't exact repeats of a text part, a line of one, or each
	// other. Each string is checked as it is, not JSON-encoded, which would
	// turn < into \u003c and line breaks into a backslash and an n, out of
	// the patterns' reach. Only exact repeats are skipped: searching the
	// text for every string would let a server make each check scan a
	// large text.
	// The result's _meta, which a client may show too, is checked the same
	// way.
	if res.StructuredContent != nil || len(res.Meta) > 0 {
		seen := map[string]bool{}
		for _, p := range parts {
			seen[p] = true
			for line := range strings.Lines(p) {
				seen[strings.TrimSuffix(line, "\n")] = true
			}
		}
		for _, s := range append(oldStructuredStrings(res.StructuredContent), oldStructuredStrings(res.Meta)...) {
			if s != "" && !seen[s] {
				seen[s] = true
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, "\n")
}

// StructuredStrings returns the strings in a structured result, keys
// included, since the model reads those too. Keys come in sorted order.
func oldStructuredStrings(v any) []string {
	if m, ok := v.(mcp.Meta); ok {
		v = map[string]any(m)
	}
	switch v.(type) {
	case nil:
		return nil
	case map[string]any, []any, string:
	default:
		// A typed value: look at it as the client will, as JSON.
		b, err := json.Marshal(v)
		if err != nil || json.Unmarshal(b, &v) != nil {
			return nil
		}
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(v)) {
				out = append(out, k)
				walk(v[k])
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(v)
	return out
}

func (k *oldCore) noteInjection(ctx context.Context, what string, v inject.Verdict) {
	if v.GuardErr != nil {
		k.log.Warn("guard model unavailable; using patterns only", "err", v.GuardErr)
	}
	summary := v.Summary()
	if summary == "" {
		return
	}
	if n := core.NoteFrom(ctx); n != nil {
		n.Injection, n.Injected = summary, v.Injection
	}
	if v.Injection {
		k.log.Warn("prompt injection in a result", "from", what, "action", string(k.opts.Inject.Action), "findings", summary)
	} else {
		k.log.Info("suspicious text in a result", "from", what, "findings", summary)
	}
}

// redactContent redacts secrets in content the model will read.
func (k *oldCore) redactContent(content []mcp.Content, counts redact.Counts) {
	for _, c := range content {
		switch c := c.(type) {
		case *mcp.TextContent:
			c.Text = k.redactString(c.Text, counts)
			c.Meta = k.redactMeta(c.Meta, counts)
		case *mcp.ImageContent:
			c.Meta = k.redactMeta(c.Meta, counts)
		case *mcp.AudioContent:
			c.Meta = k.redactMeta(c.Meta, counts)
		case *mcp.EmbeddedResource:
			k.redactResourceContents(c.Resource, counts)
			c.Meta = k.redactMeta(c.Meta, counts)
		case *mcp.ResourceLink:
			c.URI = k.redactString(c.URI, counts)
			c.Name = k.redactString(c.Name, counts)
			c.Title = k.redactString(c.Title, counts)
			c.Description = k.redactString(c.Description, counts)
			c.Meta = k.redactMeta(c.Meta, counts)
		case *mcp.ToolUseContent: //nolint:staticcheck // deprecated, but servers can still send it
			c.Name = k.redactString(c.Name, counts)
			if c.Input != nil {
				c.Input = k.opts.Redactor.Value(c.Input, counts).(map[string]any)
			}
			c.Meta = k.redactMeta(c.Meta, counts)
		case *mcp.ToolResultContent: //nolint:staticcheck // deprecated, but servers can still send it
			k.redactContent(c.Content, counts)
			if c.StructuredContent != nil {
				c.StructuredContent = k.opts.Redactor.Value(c.StructuredContent, counts)
			}
			c.Meta = k.redactMeta(c.Meta, counts)
		}
	}
}

// redactMeta redacts secrets in a _meta, which a client may show.
func (k *oldCore) redactMeta(m mcp.Meta, counts redact.Counts) mcp.Meta {
	if len(m) == 0 {
		return m
	}
	return mcp.Meta(k.opts.Redactor.Value(map[string]any(m), counts).(map[string]any))
}

// redactResourceContents redacts a resource's text, and its blob if that
// is text too.
func (k *oldCore) redactResourceContents(r *mcp.ResourceContents, counts redact.Counts) {
	if r == nil {
		return
	}
	r.Text = k.redactString(r.Text, counts)
	r.Meta = k.redactMeta(r.Meta, counts)
	if b, ok := oldBlobText(r.Blob); ok {
		if out := k.redactString(b, counts); out != b {
			r.Blob = []byte(out)
		}
	}
}

func (k *oldCore) redactString(s string, counts redact.Counts) string {
	out, c := k.opts.Redactor.String(s)
	counts.Add(c)
	return out
}

// RedactToolResult redacts secrets in a tool result, in place.
func (k *oldCore) oldRedactToolResult(ctx context.Context, res *mcp.CallToolResult) {
	if k.opts.Redactor == nil || res == nil {
		return
	}
	counts := redact.Counts{}
	k.redactContent(res.Content, counts)
	if res.StructuredContent != nil {
		res.StructuredContent = k.opts.Redactor.Value(res.StructuredContent, counts)
	}
	res.Meta = k.redactMeta(res.Meta, counts)
	k.noteRedactions(ctx, counts)
}

// RedactResource redacts secrets in a resource read, in place.
func (k *oldCore) oldRedactResource(ctx context.Context, res *mcp.ReadResourceResult) {
	if k.opts.Redactor == nil || res == nil {
		return
	}
	counts := redact.Counts{}
	for _, c := range res.Contents {
		k.redactResourceContents(c, counts)
	}
	res.Meta = k.redactMeta(res.Meta, counts)
	k.noteRedactions(ctx, counts)
}

// RedactPrompt redacts secrets in a prompt, in place.
func (k *oldCore) oldRedactPrompt(ctx context.Context, res *mcp.GetPromptResult) {
	if k.opts.Redactor == nil || res == nil {
		return
	}
	counts := redact.Counts{}
	for _, m := range res.Messages {
		if m != nil {
			k.redactContent([]mcp.Content{m.Content}, counts)
		}
	}
	res.Meta = k.redactMeta(res.Meta, counts)
	k.noteRedactions(ctx, counts)
}

func (k *oldCore) noteRedactions(ctx context.Context, counts redact.Counts) {
	if len(counts) == 0 {
		return
	}
	if n := core.NoteFrom(ctx); n != nil {
		n.Redacted = counts
	}
	k.log.Warn("redacted secrets", "redacted", counts.String())
}

// marshal encodes v as JSON, or returns "" if it can't.
func oldMarshal(v any) string {
	if v == nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return ""
	}
	return string(b)
}

// oldCore is what v0.3.0's checks needed of core.Core.
type oldCore struct {
	opts struct {
		Redactor     *redact.Redactor
		Inject       core.InjectOptions
		KeepWithheld bool
	}
	log *slog.Logger
}
