package broker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"
)

// Una llamada cancelada no deja el cliente inutilizable: su respuesta tardía se descarta.
func TestCancelledCallKeepsClientUsable(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { // broker falso: responde la primera petición tarde y la segunda enseguida
		r := bufio.NewReader(inR)
		for i := 0; ; i++ {
			line, err := ReadLine(r, MaxLine)
			if err != nil {
				return
			}
			var req Request
			_ = json.Unmarshal(line, &req)
			if i == 0 {
				time.Sleep(200 * time.Millisecond)
			}
			b, _ := json.Marshal(Response{ID: req.ID, OK: true, Result: json.RawMessage(`{"n":` + string(rune('0'+req.ID)) + `}`)})
			_, _ = outW.Write(append(b, '\n'))
		}
	}()
	c := NewClient(inW, outR)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := c.Call(ctx, "slow", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("la llamada lenta debe cortarse por el contexto: %v", err)
	}
	var out struct{ N int }
	if err := c.Call(context.Background(), "fast", nil, &out); err != nil || out.N != 2 {
		t.Fatalf("el cliente debe seguir sirviendo y entregar la respuesta correcta: %v %+v", err, out)
	}
	_ = outW.Close()
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Fatal("EOF del broker debe cerrar Done")
	}
	if err := c.Call(context.Background(), "x", nil, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("después de EOF: %v", err)
	}
}
