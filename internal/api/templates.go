package api

import (
	"html/template"
	"strings"
)

// GetFuncMap returns the common template functions used across the application.
func GetFuncMap() template.FuncMap {
	return template.FuncMap{
		"lower":    strings.ToLower,
		"replace":  strings.ReplaceAll,
		"split":    strings.Split,
		"contains": strings.Contains,
		// safeURL bypasses html/template's contextual auto-escaping and MUST only
		// be fed trusted, server-generated values. Its only caller is the
		// server-generated TOTP QR data: URI (login_totp_setup*.html).
		"safeURL": func(s string) template.URL { return template.URL(s) }, // #nosec G203
		"add":     func(a, b int) int { return a + b },
		"sub":     func(a, b int) int { return a - b },
	}
}
