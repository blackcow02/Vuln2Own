// Package prompts holds the model prompt templates and the strict JSON output
// schemas for every model task.
package prompts

import "embed"

//go:embed *.md
var FS embed.FS
