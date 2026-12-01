package model

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// Meta is a _meta object.
type Meta map[string]any

// Annotations are a piece of content's hints for the client.
type Annotations struct {
	Audience     []string `json:"audience,omitempty"`
	LastModified string   `json:"lastModified,omitempty"`
	Priority     float64  `json:"priority,omitempty"`
}

// Icon is an icon a resource link offers.
type Icon struct {
	Source   string   `json:"src"`
	MIMEType string   `json:"mimeType,omitempty"`
	Sizes    []string `json:"sizes,omitempty"`
	Theme    string   `json:"theme,omitempty"`
}

// Content is one piece of a tool result or a prompt message. Its JSON is
// MCP's, field for field, as the SDK writes it.
type Content interface {
	isContent()
}

// TextContent is text.
type TextContent struct {
	Text        string
	Meta        Meta
	Annotations *Annotations
}

// ImageContent is an image; Data is the decoded bytes.
type ImageContent struct {
	Data        []byte
	MIMEType    string
	Meta        Meta
	Annotations *Annotations
}

// AudioContent is audio; Data is the decoded bytes.
type AudioContent struct {
	Data        []byte
	MIMEType    string
	Meta        Meta
	Annotations *Annotations
}

// ResourceLink points to a resource.
type ResourceLink struct {
	URI         string
	Name        string
	Title       string
	Description string
	MIMEType    string
	Size        *int64
	Meta        Meta
	Annotations *Annotations
	Icons       []Icon
}

// EmbeddedResource carries a resource's contents.
type EmbeddedResource struct {
	Resource    *ResourceContents
	Meta        Meta
	Annotations *Annotations
}

// ToolUseContent is a request to use a tool, meant for sampling.
type ToolUseContent struct {
	ID    string
	Name  string
	Input map[string]any
	Meta  Meta
}

// ToolResultContent is a tool's result, meant for sampling.
type ToolResultContent struct {
	ToolUseID         string
	Content           []Content
	StructuredContent any
	IsError           bool
	Meta              Meta
}

func (*TextContent) isContent()       {}
func (*ImageContent) isContent()      {}
func (*AudioContent) isContent()      {}
func (*ResourceLink) isContent()      {}
func (*EmbeddedResource) isContent()  {}
func (*ToolUseContent) isContent()    {}
func (*ToolResultContent) isContent() {}

// ResourceContents are a resource's contents: text, or a blob of decoded
// bytes.
type ResourceContents struct {
	URI      string `json:"uri"`
	MIMEType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
	Blob     []byte `json:"blob,omitzero"`
	Meta     Meta   `json:"_meta,omitempty"`
}

// CallToolResult is a tool's result.
type CallToolResult struct {
	Meta              Meta      `json:"_meta,omitempty"`
	Content           []Content `json:"content"`
	StructuredContent any       `json:"structuredContent,omitempty"`
	IsError           bool      `json:"isError,omitempty"`
}

// GetPromptResult is a prompt.
type GetPromptResult struct {
	Meta        Meta             `json:"_meta,omitempty"`
	Description string           `json:"description,omitempty"`
	Messages    []*PromptMessage `json:"messages"`
}

// PromptMessage is one of a prompt's messages.
type PromptMessage struct {
	Content Content `json:"content"`
	Role    string  `json:"role"`
}

// ReadResourceResult is a resource read.
type ReadResourceResult struct {
	Meta     Meta                `json:"_meta,omitempty"`
	Contents []*ResourceContents `json:"contents"`
}

// The JSON of each content type, as the SDK writes it.

// MarshalJSON encodes TextContent as MCP does.
func (c *TextContent) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Type        string       `json:"type"`
		Text        string       `json:"text"`
		Meta        Meta         `json:"_meta,omitempty"`
		Annotations *Annotations `json:"annotations,omitempty"`
	}{"text", c.Text, c.Meta, c.Annotations})
}

type imageAudioWire struct {
	Type        string       `json:"type"`
	MIMEType    string       `json:"mimeType"`
	Data        []byte       `json:"data"`
	Meta        Meta         `json:"_meta,omitempty"`
	Annotations *Annotations `json:"annotations,omitempty"`
}

// MarshalJSON encodes ImageContent as MCP does.
func (c *ImageContent) MarshalJSON() ([]byte, error) {
	return json.Marshal(imageAudioWire{"image", c.MIMEType, nonNil(c.Data), c.Meta, c.Annotations})
}

// MarshalJSON encodes AudioContent as MCP does.
func (c *AudioContent) MarshalJSON() ([]byte, error) {
	return json.Marshal(imageAudioWire{"audio", c.MIMEType, nonNil(c.Data), c.Meta, c.Annotations})
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// MarshalJSON encodes ResourceLink as MCP does.
func (c *ResourceLink) MarshalJSON() ([]byte, error) {
	return json.Marshal(&wireContent{
		Type: "resource_link", URI: c.URI, Name: c.Name, Title: c.Title, Description: c.Description,
		MIMEType: c.MIMEType, Size: c.Size, Meta: c.Meta, Annotations: c.Annotations, Icons: c.Icons,
	})
}

// MarshalJSON encodes EmbeddedResource as MCP does.
func (c *EmbeddedResource) MarshalJSON() ([]byte, error) {
	return json.Marshal(&wireContent{Type: "resource", Resource: c.Resource, Meta: c.Meta, Annotations: c.Annotations})
}

// MarshalJSON encodes ToolUseContent as MCP does.
func (c *ToolUseContent) MarshalJSON() ([]byte, error) {
	input := c.Input
	if input == nil {
		input = map[string]any{}
	}
	return json.Marshal(struct {
		Type  string         `json:"type"`
		ID    string         `json:"id"`
		Name  string         `json:"name"`
		Input map[string]any `json:"input"`
		Meta  Meta           `json:"_meta,omitempty"`
	}{"tool_use", c.ID, c.Name, input, c.Meta})
}

// MarshalJSON encodes ToolResultContent as MCP does.
func (c *ToolResultContent) MarshalJSON() ([]byte, error) {
	nested := []json.RawMessage{}
	for _, x := range c.Content {
		b, err := json.Marshal(x)
		if err != nil {
			return nil, err
		}
		nested = append(nested, b)
	}
	return json.Marshal(struct {
		Type              string            `json:"type"`
		ToolUseID         string            `json:"toolUseId"`
		Content           []json.RawMessage `json:"content"`
		StructuredContent any               `json:"structuredContent,omitempty"`
		IsError           bool              `json:"isError,omitempty"`
		Meta              Meta              `json:"_meta,omitempty"`
	}{"tool_result", c.ToolUseID, nested, c.StructuredContent, c.IsError, c.Meta})
}

// wireContent is every content type's fields, for decoding.
type wireContent struct {
	Type              string            `json:"type"`
	Text              string            `json:"text,omitempty"`
	MIMEType          string            `json:"mimeType,omitempty"`
	Data              []byte            `json:"data,omitempty"`
	Resource          *ResourceContents `json:"resource,omitempty"`
	URI               string            `json:"uri,omitempty"`
	Name              string            `json:"name,omitempty"`
	Title             string            `json:"title,omitempty"`
	Description       string            `json:"description,omitempty"`
	Size              *int64            `json:"size,omitempty"`
	Meta              Meta              `json:"_meta,omitempty"`
	Annotations       *Annotations      `json:"annotations,omitempty"`
	Icons             []Icon            `json:"icons,omitempty"`
	ID                string            `json:"id,omitempty"`
	Input             map[string]any    `json:"input,omitempty"`
	ToolUseID         string            `json:"toolUseId,omitempty"`
	NestedContent     []*wireContent    `json:"content,omitempty"`
	StructuredContent any               `json:"structuredContent,omitempty"`
	IsError           bool              `json:"isError,omitempty"`
}

// DecodeCallToolResult decodes a tool result from JSON. Keys are matched
// exactly, never case-insensitively, so a "TEXT" beside a "text" is never
// read, and nothing outside the fields portcullis knows is kept. Numbers
// in structured content, inputs and _meta stay json.Number. A content type
// it doesn't know, or a field of the wrong type, is an error.
func DecodeCallToolResult(data []byte) (*CallToolResult, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("model: a tool result must be an object")
	}
	return callToolResultFrom(m)
}

func callToolResultFrom(m map[string]any) (*CallToolResult, error) {
	var r CallToolResult
	var err error
	if r.Meta, err = metaField(m); err != nil {
		return nil, err
	}
	if r.Content, err = contentList(m["content"]); err != nil {
		return nil, err
	}
	r.StructuredContent = m["structuredContent"]
	if r.IsError, err = boolField(m, "isError"); err != nil {
		return nil, err
	}
	return &r, nil
}

func contentList(v any) ([]Content, error) {
	if v == nil {
		return nil, nil
	}
	items, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("model: content must be a list")
	}
	var out []Content
	for _, x := range items {
		m, ok := x.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("model: a content item must be an object")
		}
		c, err := contentFrom(m)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func contentFrom(m map[string]any) (Content, error) {
	f := fields{m: m}
	meta, _ := f.meta()
	var c Content
	switch typ := f.str("type"); typ {
	case "text":
		c = &TextContent{Text: f.str("text"), Meta: meta, Annotations: f.annotations()}
	case "image", "audio":
		data := f.bytes("data")
		if typ == "image" {
			c = &ImageContent{Data: data, MIMEType: f.str("mimeType"), Meta: meta, Annotations: f.annotations()}
		} else {
			c = &AudioContent{Data: data, MIMEType: f.str("mimeType"), Meta: meta, Annotations: f.annotations()}
		}
	case "resource_link":
		c = &ResourceLink{
			URI: f.str("uri"), Name: f.str("name"), Title: f.str("title"), Description: f.str("description"),
			MIMEType: f.str("mimeType"), Size: f.size(), Meta: meta, Annotations: f.annotations(), Icons: f.icons(),
		}
	case "resource":
		rc, err := resourceContentsFrom(m["resource"])
		if err != nil {
			f.err = err
		}
		c = &EmbeddedResource{Resource: rc, Meta: meta, Annotations: f.annotations()}
	case "tool_use":
		input, _ := m["input"].(map[string]any)
		if m["input"] != nil && input == nil {
			f.err = fmt.Errorf("model: tool_use input must be an object")
		}
		c = &ToolUseContent{ID: f.str("id"), Name: f.str("name"), Input: input, Meta: meta}
	case "tool_result":
		nested, err := contentList(m["content"])
		if err != nil {
			return nil, err
		}
		c = &ToolResultContent{ToolUseID: f.str("toolUseId"), Content: nested, StructuredContent: m["structuredContent"], IsError: f.boolean("isError"), Meta: meta}
	default:
		return nil, fmt.Errorf("model: unknown content type %q", typ)
	}
	if _, err := f.meta(); err != nil {
		return nil, err
	}
	if f.err != nil {
		return nil, f.err
	}
	return c, nil
}

func resourceContentsFrom(v any) (*ResourceContents, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("model: resource contents must be an object")
	}
	f := fields{m: m}
	meta, err := f.meta()
	if err != nil {
		return nil, err
	}
	rc := &ResourceContents{URI: f.str("uri"), MIMEType: f.str("mimeType"), Text: f.str("text"), Blob: f.bytes("blob"), Meta: meta}
	return rc, f.err
}

// fields reads an object's fields by their exact keys, remembering the
// first one of the wrong type.
type fields struct {
	m   map[string]any
	err error
}

func (f *fields) fail(key, want string) {
	if f.err == nil {
		f.err = fmt.Errorf("model: %s must be %s", key, want)
	}
}

func (f *fields) str(key string) string {
	v, ok := f.m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		f.fail(key, "a string")
	}
	return s
}

func (f *fields) boolean(key string) bool {
	v, ok := f.m[key]
	if !ok || v == nil {
		return false
	}
	b, ok := v.(bool)
	if !ok {
		f.fail(key, "true or false")
	}
	return b
}

func (f *fields) bytes(key string) []byte {
	s := f.str(key)
	if s == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		f.fail(key, "base64")
	}
	return b
}

func (f *fields) size() *int64 {
	v, ok := f.m["size"]
	if !ok || v == nil {
		return nil
	}
	n, ok := v.(json.Number)
	if !ok {
		f.fail("size", "a number")
		return nil
	}
	i, err := n.Int64()
	if err != nil {
		f.fail("size", "an integer")
		return nil
	}
	return &i
}

func (f *fields) meta() (Meta, error) {
	v, ok := f.m["_meta"]
	if !ok || v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("model: _meta must be an object")
	}
	return Meta(m), nil
}

func (f *fields) annotations() *Annotations {
	v, ok := f.m["annotations"]
	if !ok || v == nil {
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		f.fail("annotations", "an object")
		return nil
	}
	a := fields{m: m}
	out := &Annotations{LastModified: a.str("lastModified")}
	if p, ok := m["priority"]; ok && p != nil {
		n, ok := p.(json.Number)
		if !ok {
			a.fail("priority", "a number")
		} else if x, err := n.Float64(); err == nil {
			out.Priority = x
		}
	}
	if aud, ok := m["audience"]; ok && aud != nil {
		list, ok := aud.([]any)
		if !ok {
			a.fail("audience", "a list")
		}
		for _, x := range list {
			s, ok := x.(string)
			if !ok {
				a.fail("audience", "a list of strings")
				continue
			}
			out.Audience = append(out.Audience, s)
		}
	}
	if a.err != nil && f.err == nil {
		f.err = a.err
	}
	return out
}

func (f *fields) icons() []Icon {
	v, ok := f.m["icons"]
	if !ok || v == nil {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		f.fail("icons", "a list")
		return nil
	}
	var out []Icon
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok {
			f.fail("icons", "a list of objects")
			continue
		}
		i := fields{m: m}
		icon := Icon{Source: i.str("src"), MIMEType: i.str("mimeType"), Theme: i.str("theme")}
		if sz, ok := m["sizes"].([]any); ok {
			for _, s := range sz {
				if s, ok := s.(string); ok {
					icon.Sizes = append(icon.Sizes, s)
				}
			}
		}
		if i.err != nil && f.err == nil {
			f.err = i.err
		}
		out = append(out, icon)
	}
	return out
}

func boolField(m map[string]any, key string) (bool, error) {
	f := fields{m: m}
	b := f.boolean(key)
	return b, f.err
}

func metaField(m map[string]any) (Meta, error) {
	f := fields{m: m}
	return f.meta()
}
