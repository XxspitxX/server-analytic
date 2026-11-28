// Package termio lee las respuestas del operador línea por línea, sin leer de más.
//
// La sesión paso a paso (internal/apply) abre la shell del operador y ejecuta comandos que usan
// la misma terminal. Por eso este lector:
//
//   - lee byte a byte hasta '\n': lo que el operador escriba después de la línea actual queda
//     sin leer, para su shell o para el comando;
//   - tiene a lo sumo UNA lectura en curso. Si el contexto se cancela mientras espera, esa
//     lectura queda pendiente y la próxima llamada a ReadLine recibe su resultado en lugar de
//     abrir otra. Así, tras una interrupción, un solo Enter cierra la terminal del enlace
//     "Resolver" (fix --wait).
//
// No ejecuta comandos ni escribe archivos.
package termio

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
)

type result struct {
	line string
	err  error
}

// Lines es un lector de líneas compartido sobre un io.Reader (normalmente os.Stdin).
type Lines struct {
	r       io.Reader
	mu      sync.Mutex
	pending chan result // lectura en curso (nil = ninguna)
}

// New crea el lector.
func New(r io.Reader) *Lines { return &Lines{r: r} }

// ReadLine devuelve la próxima línea sin el '\n' final (ni '\r'). Si ctx se cancela antes de
// que llegue, devuelve ctx.Err() y la lectura queda pendiente para la próxima llamada. Al
// final de la entrada devuelve io.EOF (con la última línea parcial, si la hay, en una llamada
// anterior).
func (l *Lines) ReadLine(ctx context.Context) (string, error) {
	l.mu.Lock()
	ch := l.pending
	if ch == nil {
		ch = make(chan result, 1)
		l.pending = ch
		go l.read(ch)
	}
	l.mu.Unlock()
	select {
	case res := <-ch:
		l.mu.Lock()
		l.pending = nil
		l.mu.Unlock()
		return res.line, res.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// Pending indica si hay una lectura en curso (para las pruebas: nunca debe haberla mientras la
// shell del operador o un comando usan la terminal).
func (l *Lines) Pending() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pending == nil {
		return false
	}
	// Una lectura terminada cuyo resultado aún no se recogió ya no está leyendo.
	return len(l.pending) == 0
}

func (l *Lines) read(ch chan<- result) {
	var b strings.Builder
	buf := make([]byte, 1)
	for {
		n, err := l.r.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				ch <- result{line: strings.TrimSuffix(b.String(), "\r")}
				return
			}
			b.WriteByte(buf[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && b.Len() > 0 {
				ch <- result{line: strings.TrimSuffix(b.String(), "\r")}
				return
			}
			ch <- result{err: err}
			return
		}
	}
}
