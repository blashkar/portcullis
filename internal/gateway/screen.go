package gateway

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/mcpadapt"
)

// The checks run on portcullis's own types (package model). These convert
// what upstreams send at the edge, run the checks, and write back what
// they changed, keeping the fields model doesn't carry.

// rpcError converts the checks' errors to the SDK's.
func rpcError(err error) error {
	var ce *core.Error
	if errors.As(err, &ce) {
		return &jsonrpc.Error{Code: ce.Code, Message: ce.Message, Data: ce.Data}
	}
	return err
}

// notWithheldText puts what was withheld into the audit note as the SDK
// encodes it, with the fields model doesn't carry.
func (g *Gateway) noteWithheldAs(ctx context.Context, v any) {
	if n := core.NoteFrom(ctx); n != nil && n.Withheld && g.opts.Recorder != nil {
		n.WithheldText = marshal(v)
	}
}

// screenToolResult redacts and checks a tool result.
func (g *Gateway) screenToolResult(ctx context.Context, tool string, res *mcp.CallToolResult) *mcp.CallToolResult {
	if res == nil {
		return nil
	}
	if res.InputRequests != nil || res.RequestState != "" || res.NeedsInput() {
		// Elicitation messages and the like are text nothing checks, and
		// passing on only the rest would turn the request into an empty
		// success.
		g.log.Warn("withholding a tool result that asks for more input", "tool", tool)
		asked, _ := json.Marshal(struct {
			InputRequests mcp.InputRequestMap `json:"inputRequests,omitempty"`
			RequestState  string              `json:"requestState,omitempty"`
		}{res.InputRequests, res.RequestState})
		g.core.NoteInputRequests(ctx, asked)
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: core.InputWithheld}}}
	}
	m, err := mcpadapt.CallToolResult(res)
	if err != nil {
		g.log.Warn("withholding a tool result portcullis can't read", "tool", tool, "err", err)
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: injectWithheld}}}
	}
	g.core.RedactToolResult(ctx, m)
	mcpadapt.ApplyCallToolResult(res, m)
	out := g.core.CheckToolResult(ctx, tool, m)
	if out != m {
		g.noteWithheldAs(ctx, res)
		return mcpadapt.SDKCallToolResult(out)
	}
	mcpadapt.ApplyCallToolResult(res, out)
	return res
}

// checkError redacts and checks the text of an error from a server,
// keeping its JSON-RPC code.
func (g *Gateway) checkError(ctx context.Context, what string, err error) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || !g.core.ChecksErrors() {
		return err
	}
	// The message is the one the client would have got: the SDK sends the
	// whole error's text, with the code of the server's error inside it.
	out := &jsonrpc.Error{Message: err.Error()}
	var we *jsonrpc.Error
	if errors.As(err, &we) {
		out.Code = we.Code
	}
	out.Message = g.core.CheckErrorText(ctx, what, out.Message)
	return out
}

// screenPrompt redacts and checks a prompt; an error means it is withheld.
func (g *Gateway) screenPrompt(ctx context.Context, name string, res *mcp.GetPromptResult) error {
	if res == nil {
		return nil
	}
	m, err := mcpadapt.GetPromptResult(res)
	if err != nil {
		g.log.Warn("withholding a prompt portcullis can't read", "prompt", name, "err", err)
		return &core.WithheldError{What: "prompt"}
	}
	g.core.RedactPrompt(ctx, m)
	mcpadapt.ApplyGetPromptResult(res, m)
	if berr := g.core.CheckPrompt(ctx, name, m); berr != nil {
		g.noteWithheldAs(ctx, res)
		return berr
	}
	mcpadapt.ApplyGetPromptResult(res, m)
	return nil
}

// screenResource redacts and checks a resource read; an error means it is
// withheld.
func (g *Gateway) screenResource(ctx context.Context, uri string, res *mcp.ReadResourceResult) error {
	if res == nil {
		return nil
	}
	m := mcpadapt.ReadResourceResult(res)
	g.core.RedactResource(ctx, m)
	mcpadapt.ApplyReadResourceResult(res, m)
	if berr := g.core.CheckResource(ctx, uri, m); berr != nil {
		g.noteWithheldAs(ctx, res)
		return berr
	}
	return nil
}
