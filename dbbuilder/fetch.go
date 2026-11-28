package dbbuilder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// HTTPFetcher descarga por HTTPS con caché opcional en disco (solo en la estación).
type HTTPFetcher struct {
	Client   *http.Client
	CacheDir string
	MaxAge   time.Duration
	// AuthKey es la Auth-Key de abuse.ch (MalwareBazaar). Opcional. Si está vacía se usa la
	// variable de entorno ABUSECH_AUTH_KEY. Sin ninguna, MalwareBazaar puede quedar indisponible.
	AuthKey string
}

// NewHTTPFetcher crea el fetcher.
func NewHTTPFetcher(cacheDir string) *HTTPFetcher {
	return &HTTPFetcher{Client: &http.Client{Timeout: 30 * time.Minute}, CacheDir: cacheDir, MaxAge: 12 * time.Hour}
}

// Get implementa sources.Fetcher.
func (h *HTTPFetcher) Get(ctx context.Context, url string) (io.ReadCloser, error) {
	// abuse.ch (MalwareBazaar) v2: la Auth-Key viaja en el PATH de la URL mediante el marcador
	// {AUTHKEY}. Se sustituye aquí, en el último momento, para que la clave nunca viva en la capa
	// de fuentes, en el manifiesto ni en los mensajes de error. `url` (sin clave) se usa para la
	// caché y los errores; `reqURL` (con clave) solo para la petición HTTP.
	reqURL := url
	if strings.Contains(url, "{AUTHKEY}") {
		k := h.AuthKey
		if k == "" {
			k = os.Getenv("ABUSECH_AUTH_KEY")
		}
		if k == "" {
			return nil, fmt.Errorf("MalwareBazaar requiere una Auth-Key de abuse.ch (--abusech-key o ABUSECH_AUTH_KEY; gratis en https://auth.abuse.ch/)")
		}
		reqURL = strings.ReplaceAll(url, "{AUTHKEY}", k)
		url = strings.ReplaceAll(url, "{AUTHKEY}", "<auth-key>") // identidad estable, sin clave
	}
	var cachePath string
	if h.CacheDir != "" {
		sum := sha256.Sum256([]byte(url))
		cachePath = filepath.Join(h.CacheDir, hex.EncodeToString(sum[:12]))
		if st, err := os.Stat(cachePath); err == nil && time.Since(st.ModTime()) < h.MaxAge {
			return os.Open(cachePath)
		}
	}
	var resp *http.Response
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * 5 * time.Second):
			}
		}
		// #nosec G704 -- reqURL es una constante del propio builder (sources) con la Auth-Key
		// de abuse.ch insertada en el path; el host y la ruta no son controlables por terceros.
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if rerr != nil {
			return nil, rerr
		}
		req.Header.Set("User-Agent", "server-analytic-db")
		if strings.Contains(url, "api.msrc.microsoft.com") {
			req.Header.Set("Accept", "application/json") // por defecto MSRC responde XML
		}
		resp, err = h.Client.Do(req) // #nosec G704 -- misma petición que arriba (URL fija del builder)
		if err == nil && resp.StatusCode < 500 {
			break // éxito o error definitivo del servidor (4xx): no reintentar
		}
		if err == nil {
			_ = resp.Body.Close()
			err = fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
		}
	}
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	if cachePath == "" {
		return resp.Body, nil
	}
	defer func() { _ = resp.Body.Close() }()
	if err := os.MkdirAll(h.CacheDir, 0o700); err != nil {
		return nil, err
	}
	tmp := cachePath + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		_ = f.Close()
		return nil, err
	}
	// Archivo escrito: un error al cerrar significa una descarga incompleta en la caché.
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, cachePath); err != nil {
		return nil, err
	}
	return os.Open(cachePath)
}
