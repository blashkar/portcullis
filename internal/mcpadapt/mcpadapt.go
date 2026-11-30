// Package mcpadapt converts the MCP SDK's types to package model's, at the
// edge where portcullis talks MCP. Everything the checks read is copied;
// what model leaves out is listed on its types.
package mcpadapt

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/model"
)

// Tool converts a tool's definition. The schemas are passed as they are.
func Tool(t *mcp.Tool) *model.Tool {
	if t == nil {
		return nil
	}
	return &model.Tool{
		Name: t.Name, Title: t.Title, Description: t.Description,
		InputSchema: t.InputSchema, OutputSchema: t.OutputSchema,
		Annotations: toolAnnotations(t.Annotations),
	}
}

func toolAnnotations(a *mcp.ToolAnnotations) *model.ToolAnnotations {
	if a == nil {
		return nil
	}
	return &model.ToolAnnotations{
		DestructiveHint: clone(a.DestructiveHint), IdempotentHint: a.IdempotentHint,
		OpenWorldHint: clone(a.OpenWorldHint), ReadOnlyHint: a.ReadOnlyHint, Title: a.Title,
	}
}

func clone(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

// Prompt converts a prompt's definition.
func Prompt(p *mcp.Prompt) *model.Prompt {
	if p == nil {
		return nil
	}
	out := &model.Prompt{Name: p.Name, Title: p.Title, Description: p.Description}
	for _, a := range p.Arguments {
		if a == nil {
			out.Arguments = append(out.Arguments, nil)
			continue
		}
		out.Arguments = append(out.Arguments, &model.PromptArgument{Name: a.Name, Title: a.Title, Description: a.Description, Required: a.Required})
	}
	return out
}

// Resource converts a resource's definition.
func Resource(r *mcp.Resource) *model.Resource {
	if r == nil {
		return nil
	}
	return &model.Resource{URI: r.URI, Name: r.Name, Title: r.Title, Description: r.Description, MIMEType: r.MIMEType}
}
