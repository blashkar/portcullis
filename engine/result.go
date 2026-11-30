package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/redact"
)

// ScreenResult redacts secrets in a tool result and checks it for prompt
// injection. result is the result as decoded JSON (a CallToolResult, with
// numbers as json.Number); it is never changed. The returned value is
// always the one to send, never nil:
//
//   - the result, with secrets redacted and, in warn mode, a warning
//     before its content, built only from what was checked: content,
//     structuredContent and isError. Other fields, _meta included, are
//     dropped, since nothing checked them;
//   - or, if it was withheld (Decision.Allowed is false), an error result
//     saying so. A result that can't be read as a tool result is withheld
//     too.
func (e *Engine) ScreenResult(ctx context.Context, c Call, result map[string]any) (map[string]any, Decision) {
	typed, err := toTyped(result)
	if err != nil {
		e.log.Warn("withholding a tool result that can't be read", "tool", c.Tool, "err", err)
		return withheldResult(), c.echo(Decision{Code: CodeResultInvalid, Taints: true, Reason: "the result can't be read as a tool result: " + err.Error()})
	}
	var n core.Note
	ctx = core.WithNote(ctx, &n)
	e.core.RedactToolResult(ctx, typed)
	checked := e.core.CheckToolResult(ctx, c.Tool, typed)
	d := c.echo(e.screenDecision(n))
	if n.Withheld {
		return withheldResult(), d
	}

	out := map[string]any{}
	content, err := toGeneric(checked.Content)
	if err != nil {
		return withheldResult(), c.echo(Decision{Code: CodeResultInvalid, Taints: true, Reason: "the checked content can't be encoded"})
	}
	if content == nil {
		content = []any{}
	}
	out["content"] = dropMeta(content)
	if checked.IsError {
		out["isError"] = true
	}
	if sc, ok := result["structuredContent"]; ok {
		// The same strings the typed check saw, numbers kept exact.
		sc = core.CopyValue(sc)
		if r := e.core.Options().Redactor; r != nil {
			sc = r.Value(sc, redact.Counts{})
		}
		out["structuredContent"] = sc
	}
	return out, d
}

// ScreenError redacts and checks an error message from a server, which
// the caller would show the model like a result. It returns the message to
// send: the original, redacted, with a warning before it in warn mode, or
// a notice in its place if it was withheld.
func (e *Engine) ScreenError(ctx context.Context, c Call, message string) (string, Decision) {
	var n core.Note
	ctx = core.WithNote(ctx, &n)
	err := e.core.CheckError(ctx, c.Tool, errors.New(message))
	d := c.echo(e.screenDecision(n))
	var rpc *jsonrpc.Error
	if errors.As(err, &rpc) {
		return rpc.Message, d
	}
	return message, d // nothing checks errors: redaction and injection checks are off
}

func (e *Engine) screenDecision(n core.Note) Decision {
	d := Decision{Allowed: !n.Withheld, AuditWithheld: n.WithheldText, Taints: n.Injection != ""}
	if len(n.Redacted) > 0 {
		d.Findings = append(d.Findings, "redacted: "+n.Redacted.String())
	}
	if n.Injection != "" {
		d.Findings = append(d.Findings, n.Injection)
	}
	switch {
	case n.Withheld:
		d.Code = CodeInjectBlocked
	case n.Injected && e.core.Options().Inject.Action == core.InjectLog:
		d.Code = CodeInjectLogged
	case n.Injected:
		d.Code = CodeInjectWarned
	case len(n.Redacted) > 0:
		d.Code = CodeResultRedacted
	default:
		d.Code = CodeResultClean
	}
	return d
}

// withheldResult is what's sent in place of a result that is withheld.
func withheldResult() map[string]any {
	return map[string]any{
		"isError": true,
		"content": []any{map[string]any{"type": "text", "text": core.InjectWithheld}},
	}
}

// toTyped decodes a result as the SDK's type, through its JSON.
func toTyped(result map[string]any) (*mcp.CallToolResult, error) {
	if result == nil {
		return nil, errors.New("no result")
	}
	b, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	var r mcp.CallToolResult
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// toGeneric encodes v and decodes it as generic JSON, numbers exact.
func toGeneric(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	return out, dec.Decode(&out)
}

// dropMeta removes every _meta from checked content, in content items and
// in embedded resources: the checks read only the text a model sees, so
// _meta, which can carry anything, was never checked. The other fields the
// SDK models are kept: annotations are structured (audience, priority,
// lastModified), and the text fields were checked.
func dropMeta(v any) any {
	switch v := v.(type) {
	case map[string]any:
		delete(v, "_meta")
		for _, x := range v {
			dropMeta(x)
		}
	case []any:
		for _, x := range v {
			dropMeta(x)
		}
	}
	return v
}

// echo fills in the Call's caller, task and ID.
func (c Call) echo(d Decision) Decision {
	d.Caller, d.Task, d.CallID = c.Caller, c.Task, c.ID
	return d
}
