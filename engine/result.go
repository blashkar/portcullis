package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/model"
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
//     too, and so is one in which the server asks for more input before
//     it finishes (inputRequests, requestState or resultType
//     input_required), with CodeResultInvalid: nothing checks those
//     requests, and the result has nothing else to pass on.
func (e *Engine) ScreenResult(ctx context.Context, c Call, result map[string]any) (map[string]any, Decision) {
	if asksForInput(result) {
		e.log.Warn("withholding a tool result that asks for more input", "tool", c.Tool)
		var n core.Note
		asked := map[string]any{}
		for _, k := range []string{"inputRequests", "requestState"} {
			if v, ok := result[k]; ok {
				asked[k] = v
			}
		}
		raw, err := json.Marshal(asked)
		if err == nil {
			e.core.NoteInputRequests(core.WithNote(ctx, &n), raw)
		}
		d := Decision{Code: CodeResultInvalid, Taints: true, AuditWithheld: n.WithheldText, Reason: "the server asked for more input (inputRequests), which isn't passed on"}
		if len(n.Redacted) > 0 {
			d.Findings = append(d.Findings, "redacted: "+n.Redacted.String())
		}
		d.Findings = append(d.Findings, "withheld: input requests")
		return map[string]any{
			"isError": true,
			"content": []any{map[string]any{"type": "text", "text": core.InputWithheld}},
		}, c.echo(d)
	}
	typed, err := toModel(result)
	if err != nil {
		// The error can quote the server's text.
		msg := e.redacted(err.Error())
		e.log.Warn("withholding a tool result that can't be read", "tool", c.Tool, "err", msg)
		return withheldResult(), c.echo(Decision{Code: CodeResultInvalid, Taints: true, Reason: "the result can't be read as a tool result: " + msg})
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
	if checked.StructuredContent != nil {
		// Checked and redacted with the rest; numbers are still exact.
		out["structuredContent"] = checked.StructuredContent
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
	out := e.core.CheckErrorText(ctx, c.Tool, message)
	return out, c.echo(e.screenDecision(n))
}

func (e *Engine) screenDecision(n core.Note) Decision {
	d := Decision{Allowed: !n.Withheld, AuditWithheld: n.WithheldText, Taints: n.Injection != ""}
	if len(n.Redacted) > 0 {
		d.Findings = append(d.Findings, "redacted: "+n.Redacted.String())
	}
	if n.Injection != "" {
		d.Findings = append(d.Findings, n.Injection)
	}
	d.Findings = append(d.Findings, core.GuardFindings(&n)...)
	if f := core.UnredactedFinding(&n); f != "" {
		d.Findings = append(d.Findings, f)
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

// asksForInput reports whether a server's result asks the client for more
// input before the call can finish. inputRequests or requestState counts
// when present at all, even null or empty: a result that carries either is
// not a finished one, so it is withheld rather than guessed at.
func asksForInput(result map[string]any) bool {
	_, requests := result["inputRequests"]
	_, state := result["requestState"]
	return requests || state || result["resultType"] == "input_required"
}

// withheldResult is what's sent in place of a result that is withheld.
func withheldResult() map[string]any {
	return map[string]any{
		"isError": true,
		"content": []any{map[string]any{"type": "text", "text": core.InjectWithheld}},
	}
}

// toModel decodes a result into portcullis's own types, by exact keys,
// numbers kept exact. An unknown content type is an error.
func toModel(result map[string]any) (*model.CallToolResult, error) {
	if result == nil {
		return nil, errors.New("no result")
	}
	b, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return model.DecodeCallToolResult(b)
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
