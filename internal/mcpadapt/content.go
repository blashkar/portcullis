package mcpadapt

import (
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/model"
)

// Content converts SDK content to model. A type model doesn't know is an
// error, so nothing goes unchecked.
func Content(c mcp.Content) (model.Content, error) {
	switch c := c.(type) {
	case *mcp.TextContent:
		return &model.TextContent{Text: c.Text, Meta: meta(c.Meta), Annotations: annotations(c.Annotations)}, nil
	case *mcp.ImageContent:
		return &model.ImageContent{Data: c.Data, MIMEType: c.MIMEType, Meta: meta(c.Meta), Annotations: annotations(c.Annotations)}, nil
	case *mcp.AudioContent:
		return &model.AudioContent{Data: c.Data, MIMEType: c.MIMEType, Meta: meta(c.Meta), Annotations: annotations(c.Annotations)}, nil
	case *mcp.ResourceLink:
		var icons []model.Icon
		for _, i := range c.Icons {
			icons = append(icons, model.Icon{Source: i.Source, MIMEType: i.MIMEType, Sizes: i.Sizes, Theme: string(i.Theme)})
		}
		return &model.ResourceLink{
			URI: c.URI, Name: c.Name, Title: c.Title, Description: c.Description, MIMEType: c.MIMEType,
			Size: c.Size, Meta: meta(c.Meta), Annotations: annotations(c.Annotations), Icons: icons,
		}, nil
	case *mcp.EmbeddedResource:
		return &model.EmbeddedResource{Resource: ResourceContents(c.Resource), Meta: meta(c.Meta), Annotations: annotations(c.Annotations)}, nil
	case *mcp.ToolUseContent: //nolint:staticcheck // deprecated, but servers can still send it
		return &model.ToolUseContent{ID: c.ID, Name: c.Name, Input: c.Input, Meta: meta(c.Meta)}, nil
	case *mcp.ToolResultContent: //nolint:staticcheck // deprecated, but servers can still send it
		nested, err := contents(c.Content)
		if err != nil {
			return nil, err
		}
		return &model.ToolResultContent{ToolUseID: c.ToolUseID, Content: nested, StructuredContent: c.StructuredContent, IsError: c.IsError, Meta: meta(c.Meta)}, nil
	case nil:
		return nil, nil
	}
	return nil, fmt.Errorf("mcpadapt: unknown content %T", c)
}

func contents(cs []mcp.Content) ([]model.Content, error) {
	var out []model.Content
	for _, c := range cs {
		m, err := Content(c)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// SDKContent converts model content back to the SDK's.
func SDKContent(c model.Content) mcp.Content {
	switch c := c.(type) {
	case *model.TextContent:
		return &mcp.TextContent{Text: c.Text, Meta: mcp.Meta(c.Meta), Annotations: sdkAnnotations(c.Annotations)}
	case *model.ImageContent:
		return &mcp.ImageContent{Data: c.Data, MIMEType: c.MIMEType, Meta: mcp.Meta(c.Meta), Annotations: sdkAnnotations(c.Annotations)}
	case *model.AudioContent:
		return &mcp.AudioContent{Data: c.Data, MIMEType: c.MIMEType, Meta: mcp.Meta(c.Meta), Annotations: sdkAnnotations(c.Annotations)}
	case *model.ResourceLink:
		var icons []mcp.Icon
		for _, i := range c.Icons {
			icons = append(icons, mcp.Icon{Source: i.Source, MIMEType: i.MIMEType, Sizes: i.Sizes, Theme: mcp.IconTheme(i.Theme)})
		}
		return &mcp.ResourceLink{
			URI: c.URI, Name: c.Name, Title: c.Title, Description: c.Description, MIMEType: c.MIMEType,
			Size: c.Size, Meta: mcp.Meta(c.Meta), Annotations: sdkAnnotations(c.Annotations), Icons: icons,
		}
	case *model.EmbeddedResource:
		return &mcp.EmbeddedResource{Resource: SDKResourceContents(c.Resource), Meta: mcp.Meta(c.Meta), Annotations: sdkAnnotations(c.Annotations)}
	case *model.ToolUseContent:
		return &mcp.ToolUseContent{ID: c.ID, Name: c.Name, Input: c.Input, Meta: mcp.Meta(c.Meta)} //nolint:staticcheck // deprecated, but servers can still send it
	case *model.ToolResultContent:
		var nested []mcp.Content
		for _, x := range c.Content {
			nested = append(nested, SDKContent(x))
		}
		return &mcp.ToolResultContent{ToolUseID: c.ToolUseID, Content: nested, StructuredContent: c.StructuredContent, IsError: c.IsError, Meta: mcp.Meta(c.Meta)} //nolint:staticcheck // deprecated, but servers can still send it
	}
	return nil
}

func sdkContents(cs []model.Content) []mcp.Content {
	if cs == nil {
		return nil
	}
	out := make([]mcp.Content, len(cs))
	for i, c := range cs {
		out[i] = SDKContent(c)
	}
	return out
}

func meta(m mcp.Meta) model.Meta {
	if m == nil {
		return nil
	}
	return model.Meta(m)
}

func annotations(a *mcp.Annotations) *model.Annotations {
	if a == nil {
		return nil
	}
	out := &model.Annotations{LastModified: a.LastModified, Priority: a.Priority}
	for _, r := range a.Audience {
		out.Audience = append(out.Audience, string(r))
	}
	return out
}

func sdkAnnotations(a *model.Annotations) *mcp.Annotations {
	if a == nil {
		return nil
	}
	out := &mcp.Annotations{LastModified: a.LastModified, Priority: a.Priority}
	for _, r := range a.Audience {
		out.Audience = append(out.Audience, mcp.Role(r))
	}
	return out
}

// ResourceContents converts a resource's contents.
func ResourceContents(r *mcp.ResourceContents) *model.ResourceContents {
	if r == nil {
		return nil
	}
	return &model.ResourceContents{URI: r.URI, MIMEType: r.MIMEType, Text: r.Text, Blob: r.Blob, Meta: meta(r.Meta)}
}

// SDKResourceContents converts back.
func SDKResourceContents(r *model.ResourceContents) *mcp.ResourceContents {
	if r == nil {
		return nil
	}
	return &mcp.ResourceContents{URI: r.URI, MIMEType: r.MIMEType, Text: r.Text, Blob: r.Blob, Meta: mcp.Meta(r.Meta)}
}

// CallToolResult converts a tool result.
func CallToolResult(r *mcp.CallToolResult) (*model.CallToolResult, error) {
	if r == nil {
		return nil, nil
	}
	cs, err := contents(r.Content)
	if err != nil {
		return nil, err
	}
	return &model.CallToolResult{Meta: meta(r.Meta), Content: cs, StructuredContent: r.StructuredContent, IsError: r.IsError}, nil
}

// ApplyCallToolResult writes what the checks may change back into dst,
// keeping the fields model doesn't carry. A server's input requests and
// request state are cleared: nothing checks them, and an elicitation
// message is text a client may show the model or the user.
func ApplyCallToolResult(dst *mcp.CallToolResult, m *model.CallToolResult) {
	dst.Meta, dst.Content, dst.StructuredContent, dst.IsError = mcp.Meta(m.Meta), sdkContents(m.Content), m.StructuredContent, m.IsError
	dst.InputRequests, dst.RequestState = nil, ""
}

// SDKCallToolResult converts a tool result back, as a new value.
func SDKCallToolResult(m *model.CallToolResult) *mcp.CallToolResult {
	r := &mcp.CallToolResult{}
	ApplyCallToolResult(r, m)
	return r
}

// GetPromptResult converts a prompt.
func GetPromptResult(r *mcp.GetPromptResult) (*model.GetPromptResult, error) {
	if r == nil {
		return nil, nil
	}
	out := &model.GetPromptResult{Meta: meta(r.Meta), Description: r.Description}
	for _, m := range r.Messages {
		if m == nil {
			out.Messages = append(out.Messages, nil)
			continue
		}
		c, err := Content(m.Content)
		if err != nil {
			return nil, err
		}
		out.Messages = append(out.Messages, &model.PromptMessage{Content: c, Role: string(m.Role)})
	}
	return out, nil
}

// ApplyGetPromptResult writes what the checks may change back into dst.
func ApplyGetPromptResult(dst *mcp.GetPromptResult, m *model.GetPromptResult) {
	dst.Meta, dst.Description = mcp.Meta(m.Meta), m.Description
	dst.Messages = nil
	for _, x := range m.Messages {
		if x == nil {
			dst.Messages = append(dst.Messages, nil)
			continue
		}
		dst.Messages = append(dst.Messages, &mcp.PromptMessage{Content: SDKContent(x.Content), Role: mcp.Role(x.Role)})
	}
}

// ReadResourceResult converts a resource read.
func ReadResourceResult(r *mcp.ReadResourceResult) *model.ReadResourceResult {
	if r == nil {
		return nil
	}
	out := &model.ReadResourceResult{Meta: meta(r.Meta)}
	for _, c := range r.Contents {
		out.Contents = append(out.Contents, ResourceContents(c))
	}
	return out
}

// ApplyReadResourceResult writes what the checks may change back into dst.
func ApplyReadResourceResult(dst *mcp.ReadResourceResult, m *model.ReadResourceResult) {
	dst.Meta = mcp.Meta(m.Meta)
	dst.Contents = nil
	for _, c := range m.Contents {
		dst.Contents = append(dst.Contents, SDKResourceContents(c))
	}
}
