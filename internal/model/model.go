// Package model holds portcullis's own types for what MCP servers offer:
// the parts of tools, prompts and resources its checks read. The checks
// use these rather than an MCP SDK's types, so what they depend on stays
// small. Package mcpadapt converts from the SDK's.
//
// The JSON encodings are part of how pins are hashed (see package pin):
// field order, names and omitempty must stay as they are.
package model

// Tool is a tool's definition. Its _meta and icons aren't kept: the checks
// don't read them.
type Tool struct {
	Name         string           `json:"name"`
	Title        string           `json:"title,omitempty"`
	Description  string           `json:"description,omitempty"`
	InputSchema  any              `json:"inputSchema"`
	OutputSchema any              `json:"outputSchema,omitempty"`
	Annotations  *ToolAnnotations `json:"annotations,omitempty"`
}

// ToolAnnotations are a tool's hints. Its JSON, field order included, is
// the MCP schema's, which pins hash.
type ToolAnnotations struct {
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	Title           string `json:"title,omitempty"`
}

// Prompt is a prompt's definition.
type Prompt struct {
	Name        string            `json:"name"`
	Title       string            `json:"title,omitempty"`
	Description string            `json:"description,omitempty"`
	Arguments   []*PromptArgument `json:"arguments,omitempty"`
}

// PromptArgument is one of a prompt's arguments. Its JSON, field order
// included, is the MCP schema's, which pins hash.
type PromptArgument struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Resource is a resource's definition, without its size, annotations,
// _meta and icons, which the checks don't read.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MIMEType    string `json:"mimeType,omitempty"`
}
