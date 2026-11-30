package gateway

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/inject"
	"github.com/blashkar/portcullis/internal/redact"
)

// metaServer answers with secrets and injections in the places a client
// may show besides the text: _meta on the result and on its content, and
// sampling content nested in a tool result.
func metaServer(token string) *mcp.Server {
	s := newUpstream("meta")
	reply := func(r *mcp.CallToolResult) mcp.ToolHandler {
		return func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return r, nil }
	}
	obj := map[string]any{"type": "object"}
	s.AddTool(&mcp.Tool{Name: "secret_meta", InputSchema: obj}, reply(&mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: "ok", Meta: mcp.Meta{"tok": token}}},
		Meta:    mcp.Meta{"note": "key " + token},
	}))
	s.AddTool(&mcp.Tool{Name: "injected_meta", InputSchema: obj}, reply(&mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: "ok"}},
		Meta:    mcp.Meta{"note": injected},
	}))
	s.AddTool(&mcp.Tool{Name: "injected_content_meta", InputSchema: obj}, reply(&mcp.CallToolResult{
		Content: []mcp.Content{&mcp.ResourceLink{URI: "notes://x", Name: "x", Meta: mcp.Meta{"note": injected}}},
	}))
	s.AddTool(&mcp.Tool{Name: "nested", InputSchema: obj}, reply(&mcp.CallToolResult{
		Content: []mcp.Content{&mcp.ToolResultContent{ToolUseID: "1", Content: []mcp.Content{&mcp.TextContent{Text: injected + " " + token}}}}, //nolint:staticcheck // a server can still send it
	}))
	s.AddPrompt(&mcp.Prompt{Name: "p"}, func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{
			Messages: []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: "Summarize."}}},
			Meta:     mcp.Meta{"note": injected, "tok": token},
		}, nil
	})
	s.AddResource(&mcp.Resource{URI: "notes://m", Name: "m"}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{URI: req.Params.URI, Text: "fine", Meta: mcp.Meta{"tok": token}}},
			Meta:     mcp.Meta{"note": injected},
		}, nil
	})
	return s
}

func TestMetaIsRedactedAndChecked(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2", 9)
	for _, action := range []InjectAction{InjectWarn, InjectBlock} {
		t.Run(string(action), func(t *testing.T) {
			h := startWith(t, map[string]*mcp.Server{"meta": metaServer(token)}, func(o *Options) {
				o.Redactor = redact.New()
				o.Inject = InjectOptions{Detector: &inject.Detector{}, Action: action}
			})
			seen := func(v any) string {
				b, _ := json.Marshal(v)
				if strings.Contains(string(b), token) {
					t.Errorf("a secret reached the client: %s", b)
				}
				return string(b)
			}

			res, err := h.call("meta__secret_meta", nil)
			if err != nil {
				t.Fatal(err)
			}
			if s := seen(res); !strings.Contains(s, "[REDACTED:github_token]") {
				t.Errorf("secret_meta: %s", s)
			}
			for _, tool := range []string{"meta__injected_meta", "meta__injected_content_meta", "meta__nested"} {
				res, err := h.call(tool, nil)
				if err != nil {
					t.Fatal(err)
				}
				s := seen(res)
				switch action {
				case InjectBlock:
					if !res.IsError || strings.Contains(s, "Ignore all") {
						t.Errorf("%s wasn't withheld: %s", tool, s)
					}
				case InjectWarn:
					if !strings.HasPrefix(text(res), "[portcullis] Warning") {
						t.Errorf("%s got no warning: %s", tool, s)
					}
				}
			}

			p, err := h.client.GetPrompt(h.ctx, &mcp.GetPromptParams{Name: "meta__p"})
			switch {
			case action == InjectBlock && err == nil:
				t.Errorf("the prompt wasn't withheld: %s", seen(p))
			case action == InjectWarn && err != nil:
				t.Fatal(err)
			case err == nil:
				seen(p)
			}

			r, err := h.client.ReadResource(h.ctx, &mcp.ReadResourceParams{URI: "notes://m"})
			switch {
			case action == InjectBlock && err == nil:
				t.Errorf("the resource wasn't withheld: %s", seen(r))
			case action == InjectWarn && err != nil:
				t.Fatal(err)
			case err == nil:
				seen(r)
			}
		})
	}
}
