package gateway

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/mcpadapt"
)

// InjectAction is what happens to a result that looks like a prompt
// injection.
type InjectAction = core.InjectAction

// Inject actions.
const (
	InjectWarn  = core.InjectWarn
	InjectBlock = core.InjectBlock
	InjectLog   = core.InjectLog
)

// InjectOptions configure prompt-injection checks on what servers return.
type InjectOptions = core.InjectOptions

const (
	injectWarning  = core.InjectWarning
	injectWithheld = core.InjectWithheld
	promptWarning  = core.PromptWarning
)

// resultText is the text of a tool result the model will read.
func resultText(res *mcp.CallToolResult) string {
	m, err := mcpadapt.CallToolResult(res)
	if err != nil {
		return ""
	}
	return core.ResultText(m)
}

// withheldError is the error for a resource or prompt withheld as an
// injection.
type withheldError struct{ what string }

func (e *withheldError) Error() string { return (&core.WithheldError{What: e.what}).Error() }
