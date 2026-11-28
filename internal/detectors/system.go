package detectors

import (
	"context"
	"sync"
	"time"
)

// Proc describe un proceso en ejecución.
type Proc struct {
	PID     int32
	PPID    int32
	Name    string
	Exe     string // ruta lógica del ejecutable
	Cmdline string
	User    string
	Deleted bool // el binario fue borrado del disco
	HasTTY  bool
}

// Socket describe un socket (en escucha o establecido).
type Socket struct {
	Proto      string // tcp | tcp6 | udp | udp6
	LocalAddr  string
	LocalPort  uint32
	RemoteAddr string
	RemotePort uint32
	State      string // LISTEN | ESTABLISHED | ...
	PID        int32
}

// ProcDetail son datos extra de un proceso para la comprobación en vivo (spec 008).
type ProcDetail struct {
	StartedAt time.Time
	CPUPct    float64
	RSS       uint64
	OpenFiles []string
	// OpenFilesErr indica que no se pudieron leer los archivos abiertos (sin privilegios).
	OpenFilesErr bool
}

// ProcDetailer lo implementan las fuentes que pueden dar detalles de un proceso.
type ProcDetailer interface {
	Detail(ctx context.Context, pid int32) (ProcDetail, error)
}

// SystemSource obtiene procesos y sockets del sistema (inyectable en pruebas).
type SystemSource interface {
	Processes(ctx context.Context) ([]Proc, error)
	Sockets(ctx context.Context) ([]Socket, error)
}

type cacheEntry struct {
	once sync.Once
	val  any
	err  error
}

var cacheMu sync.Mutex

// Cached calcula una sola vez por análisis el valor de key.
func (e *Env) Cached(key string, f func() (any, error)) (any, error) {
	cacheMu.Lock()
	if e.cache == nil {
		e.cache = map[string]*cacheEntry{}
	}
	ce, ok := e.cache[key]
	if !ok {
		ce = &cacheEntry{}
		e.cache[key] = ce
	}
	cacheMu.Unlock()
	ce.once.Do(func() { ce.val, ce.err = f() })
	return ce.val, ce.err
}

// Procs devuelve los procesos (cacheados).
func (e *Env) Procs(ctx context.Context) ([]Proc, error) {
	if e.System == nil {
		return nil, nil
	}
	v, err := e.Cached("procs", func() (any, error) { return e.System.Processes(ctx) })
	p, _ := v.([]Proc)
	return p, err
}

// Sockets devuelve los sockets (cacheados).
func (e *Env) Sockets(ctx context.Context) ([]Socket, error) {
	if e.System == nil {
		return nil, nil
	}
	v, err := e.Cached("sockets", func() (any, error) { return e.System.Sockets(ctx) })
	s, _ := v.([]Socket)
	return s, err
}

// IsLoopback indica si una dirección local es de loopback.
func IsLoopback(addr string) bool {
	return addr == "127.0.0.1" || addr == "::1" || len(addr) > 4 && addr[:4] == "127." || addr == "localhost" || addr == "::ffff:127.0.0.1"
}
