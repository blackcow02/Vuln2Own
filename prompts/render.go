package prompts

import (
	"bytes"
	"fmt"
	"text/template"
)

// Render returns the prompt named name (e.g. "owner") from the embedded files,
// executed as a text/template with data (may be nil).
func Render(name string, data any) (string, error) {
	raw, err := FS.ReadFile(name + ".md")
	if err != nil {
		return "", fmt.Errorf("read prompt %q: %w", name, err)
	}
	if data == nil {
		return string(raw), nil
	}
	t, err := template.New(name).Option("missingkey=error").Parse(string(raw))
	if err != nil {
		return "", fmt.Errorf("parse prompt %q: %w", name, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("render prompt %q: %w", name, err)
	}
	return buf.String(), nil
}
