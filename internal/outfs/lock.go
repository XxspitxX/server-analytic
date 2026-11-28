package outfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ErrLocked indica que otro análisis está en curso con el mismo directorio de salida.
var ErrLocked = errors.New("otro análisis está en curso")

// Lock es un candado de proceso basado en archivo (<dir>/.lock con PID y hostname).
type Lock struct {
	w    *Writer
	path string
}

// Lock toma el candado de dir. Si existe un lock cuyo PID sigue vivo, devuelve ErrLocked;
// un lock huérfano (PID muerto) se reemplaza.
func (w *Writer) Lock(dir string) (*Lock, error) {
	p, err := w.check(filepath.Join(dir, ".lock"))
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	content := []byte(fmt.Sprintf("%d\n%s\n", os.Getpid(), host))
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
		if err == nil {
			_, werr := f.Write(content)
			cerr := f.Close()
			if werr != nil {
				return nil, werr
			}
			if cerr != nil {
				return nil, cerr
			}
			return &Lock{w: w, path: p}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil, rerr
		}
		pid, _ := strconv.Atoi(strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0]))
		if pid == 0 {
			// Otro proceso acaba de crear el candado y todavía no escribió su PID: no es
			// huérfano mientras sea reciente.
			if st, serr := os.Stat(p); serr == nil && time.Since(st.ModTime()) < 5*time.Second {
				return nil, fmt.Errorf("%w (recién creado)", ErrLocked)
			}
		}
		if pid > 0 && pid != os.Getpid() && processAlive(pid) {
			return nil, fmt.Errorf("%w (PID %d)", ErrLocked, pid)
		}
		if pid == os.Getpid() {
			return nil, fmt.Errorf("%w (este proceso)", ErrLocked)
		}
		if err := os.Remove(p); err != nil {
			return nil, err
		}
	}
	return nil, ErrLocked
}

// Release libera el candado.
func (l *Lock) Release() {
	if l != nil {
		_ = os.Remove(l.path)
	}
}
