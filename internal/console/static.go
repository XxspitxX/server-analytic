package console

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

// Página de la consola: HTML, CSS y JS propios, sin dependencias ni recursos externos
// (salvaguarda 10). Los datos se insertan siempre como texto (prueba TestNoUnsafeDOM).
//
//go:embed static
var staticFS embed.FS

func staticFile(name string) ([]byte, bool) {
	if strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
		return nil, false
	}
	b, err := fs.ReadFile(staticFS, "static/"+name)
	return b, err == nil
}

func serveStatic(w http.ResponseWriter, r *http.Request, name string) {
	b, ok := staticFile(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ct := mime.TypeByExtension(path.Ext(name))
	switch path.Ext(name) {
	case ".js":
		ct = "text/javascript; charset=utf-8"
	case ".css":
		ct = "text/css; charset=utf-8"
	case ".html":
		ct = "text/html; charset=utf-8"
	case ".svg":
		ct = "image/svg+xml"
	}
	w.Header().Set("Content-Type", ct)
	_, _ = w.Write(b) // #nosec G705 -- archivos estáticos embebidos en el binario, no datos del usuario
}

// staticHandler sirve /static/<archivo> (sin listados de carpetas).
func staticHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/static/")
		if name == "" || strings.HasSuffix(name, "/") || strings.HasSuffix(name, ".html") {
			http.NotFound(w, r)
			return
		}
		serveStatic(w, r, name)
	})
}
