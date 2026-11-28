package termio

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReadLineNoReadAhead(t *testing.T) {
	r := strings.NewReader("uno\r\ndos\nresto sin leer")
	l := New(r)
	for _, want := range []string{"uno", "dos"} {
		got, err := l.ReadLine(context.Background())
		if err != nil || got != want {
			t.Fatalf("ReadLine = %q, %v; quiero %q", got, err, want)
		}
	}
	if r.Len() != len("resto sin leer") {
		t.Fatalf("leyó de más: quedan %d bytes", r.Len())
	}
	if l.Pending() {
		t.Fatal("no debe quedar una lectura en curso")
	}
}

func TestReadLineEOF(t *testing.T) {
	l := New(strings.NewReader("parcial"))
	if got, err := l.ReadLine(context.Background()); err != nil || got != "parcial" {
		t.Fatalf("última línea parcial: %q, %v", got, err)
	}
	if _, err := l.ReadLine(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("quiero io.EOF, tengo %v", err)
	}
}

// gate entrega su contenido solo cuando se abre y cuenta las lecturas simultáneas.
type gate struct {
	mu         sync.Mutex
	open       chan struct{}
	data       []byte
	active     int
	maxActive  int
	totalReads int
}

func (g *gate) Read(p []byte) (int, error) {
	g.mu.Lock()
	g.active++
	g.totalReads++
	if g.active > g.maxActive {
		g.maxActive = g.active
	}
	g.mu.Unlock()
	<-g.open
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
	if len(g.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, g.data[:1])
	g.data = g.data[1:]
	return n, nil
}

func TestCancelledReadIsHandedToNextCall(t *testing.T) {
	g := &gate{open: make(chan struct{}), data: []byte("\nsiguiente\n")}
	l := New(g)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := l.ReadLine(ctx); done <- err }()
	time.Sleep(20 * time.Millisecond)
	if !l.Pending() {
		t.Fatal("debe haber una lectura en curso")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("quiero context.Canceled, tengo %v", err)
	}
	// La próxima llamada recibe la MISMA lectura (un solo Enter), sin abrir otra.
	close(g.open)
	got, err := l.ReadLine(context.Background())
	if err != nil || got != "" {
		t.Fatalf("la lectura pendiente debe entregar la línea vacía: %q, %v", got, err)
	}
	if g.maxActive != 1 {
		t.Fatalf("nunca debe haber dos lecturas a la vez: %d", g.maxActive)
	}
	if got, _ := l.ReadLine(context.Background()); got != "siguiente" {
		t.Fatalf("la línea siguiente queda intacta: %q", got)
	}
}
