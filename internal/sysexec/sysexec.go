// Package sysexec es el ÚNICO punto autorizado para ejecutar comandos externos
// (constitución, Principio III). Solo ejecuta comandos de una allowlist fija de solo
// lectura, con rutas absolutas, patrones de argumentos, timeout y entorno mínimo.
package sysexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// ErrNotAllowed indica un comando o argumentos fuera de la allowlist.
var ErrNotAllowed = errors.New("comando no permitido")

// ErrNotFound indica que el binario permitido no existe en este sistema.
var ErrNotFound = errors.New("comando no disponible en este sistema")

// Spec describe un comando permitido.
type Spec struct {
	// Paths: rutas absolutas candidatas (la primera que exista se usa).
	Paths []string
	// Args: patrón regex (anclado) que deben cumplir los argumentos unidos por espacio.
	Args string
	// Timeout por defecto.
	Timeout time.Duration
}

// Runner ejecuta comandos de la allowlist.
type Runner struct {
	allow map[string]Spec
	env   []string
}

// New crea un Runner con la allowlist del SO actual.
func New() *Runner { return NewWith(defaultAllowlist()) }

// NewWith crea un Runner con una allowlist explícita (tests).
func NewWith(allow map[string]Spec) *Runner {
	return &Runner{allow: allow, env: minimalEnv()}
}

// Available indica si el comando id está en la allowlist y existe en el sistema.
func (r *Runner) Available(id string) bool {
	s, ok := r.allow[id]
	if !ok {
		return false
	}
	_, err := resolve(s.Paths)
	return err == nil
}

// Run ejecuta el comando id con args y devuelve stdout.
func (r *Runner) Run(ctx context.Context, id string, args ...string) ([]byte, error) {
	s, ok := r.allow[id]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotAllowed, id)
	}
	joined := strings.Join(args, " ")
	if !regexp.MustCompile(`^(?:` + s.Args + `)$`).MatchString(joined) {
		return nil, fmt.Errorf("%w: argumentos %q para %s", ErrNotAllowed, joined, id)
	}
	path, err := resolve(s.Paths)
	if err != nil {
		return nil, err
	}
	to := s.Timeout
	if to <= 0 {
		to = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- ruta absoluta y argumentos validados contra la lista cerrada (allowlist_*.go)
	cmd.Env = r.env
	var out, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, max: 32 << 20}
	cmd.Stderr = &limitedWriter{w: &stderr, max: 1 << 20}
	err = cmd.Run()
	if ctx.Err() != nil {
		return out.Bytes(), fmt.Errorf("%s: tiempo agotado: %w", id, ctx.Err())
	}
	if err != nil {
		return out.Bytes(), fmt.Errorf("%s: %w: %s", id, err, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

func resolve(paths []string) (string, error) {
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", ErrNotFound
}

type limitedWriter struct {
	w   *bytes.Buffer
	max int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if room := l.max - l.w.Len(); room > 0 {
		if len(p) > room {
			l.w.Write(p[:room])
		} else {
			l.w.Write(p)
		}
	}
	return len(p), nil
}
