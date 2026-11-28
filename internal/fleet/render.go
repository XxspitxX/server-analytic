package fleet

import (
	"bytes"
	"embed"
	"encoding/json"
	"html/template"

	"server-analytic/internal/i18n"
)

//go:embed templates/fleet.html.tmpl
var tmplFS embed.FS

// JSON serializa la vista.
func JSON(v View) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }

// HTML genera el reporte de flota autocontenido.
func HTML(v View) ([]byte, error) {
	t, err := template.New("fleet.html.tmpl").Funcs(map[string]any{"sev": i18n.SeverityLabel, "inc": func(i int) int { return i + 1 }}).ParseFS(tmplFS, "templates/fleet.html.tmpl")
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = t.Execute(&b, v)
	return b.Bytes(), err
}
