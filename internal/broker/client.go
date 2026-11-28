package broker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

// ErrClosed indica que el broker terminó.
var ErrClosed = errors.New("el broker terminó")

// Client habla con el broker sobre un par de flujos (los pipes del proceso). Una goroutine lee
// las respuestas y las entrega por ID: si una llamada se cancela, su respuesta tardía se
// descarta y el cliente sigue sirviendo (una pestaña recargada no deja la consola inutilizable).
type Client struct {
	wmu     sync.Mutex
	w       io.Writer
	mu      sync.Mutex
	next    int
	pending map[int]chan Response
	dead    error
	closed  chan struct{}
}

// maxResponse limita una respuesta (el índice de un reporte grande va comprimido).
const maxResponse = 64 << 20

// NewClient crea un cliente: w escribe en el stdin del broker y r lee su stdout.
func NewClient(w io.Writer, r io.Reader) *Client {
	c := &Client{w: w, pending: map[int]chan Response{}, closed: make(chan struct{})}
	go c.readLoop(bufio.NewReaderSize(r, 1<<16))
	return c
}

func (c *Client) readLoop(r *bufio.Reader) {
	for {
		line, err := readLine(r, maxResponse)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = ErrClosed
			}
			c.fail(err)
			return
		}
		var resp Response
		if json.Unmarshal(line, &resp) != nil {
			continue
		}
		c.mu.Lock()
		ch, ok := c.pending[resp.ID]
		delete(c.pending, resp.ID)
		c.mu.Unlock()
		if ok {
			ch <- resp // buffer 1: nunca bloquea
		}
	}
}

func (c *Client) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dead != nil {
		return
	}
	c.dead = err
	close(c.closed)
	for id, ch := range c.pending {
		delete(c.pending, id)
		close(ch)
	}
}

// Done se cierra cuando el broker terminó (la consola debe cerrarse).
func (c *Client) Done() <-chan struct{} { return c.closed }

// Call envía una petición y decodifica el resultado en out (si no es nil). Un error del broker
// se devuelve como *Error. Si ctx termina antes de la respuesta, la llamada devuelve el error
// del contexto y la respuesta, cuando llegue, se descarta.
func (c *Client) Call(ctx context.Context, op string, args, out any) error {
	req := Request{Op: op}
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return err
		}
		req.Args = b
	}
	ch := make(chan Response, 1)
	c.mu.Lock()
	if c.dead != nil {
		c.mu.Unlock()
		return ErrClosed
	}
	c.next++
	req.ID = c.next
	c.pending[req.ID] = ch
	c.mu.Unlock()
	b, err := json.Marshal(req)
	if err != nil {
		c.forget(req.ID)
		return err
	}
	c.wmu.Lock()
	_, werr := c.w.Write(append(b, '\n'))
	c.wmu.Unlock()
	if werr != nil {
		c.forget(req.ID)
		c.fail(ErrClosed)
		return ErrClosed
	}
	var resp Response
	var ok bool
	select {
	case <-ctx.Done():
		c.forget(req.ID)
		return ctx.Err()
	case resp, ok = <-ch:
		if !ok {
			return ErrClosed
		}
	}
	if !resp.OK {
		if resp.Error == nil {
			return Errf(CodeInternal, "error sin detalle")
		}
		return resp.Error
	}
	if out != nil && len(resp.Result) > 0 {
		return json.Unmarshal(resp.Result, out)
	}
	return nil
}

func (c *Client) forget(id int) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

// ErrTooLong indica una línea de más de max bytes (ya descartada entera).
var ErrTooLong = errors.New("línea demasiado larga")

// readLine lee una línea completa (sin el salto). Si pasa de max bytes, la consume entera y
// devuelve ErrTooLong, para que la siguiente lectura empiece en la línea siguiente.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		if !tooLong {
			buf = append(buf, chunk...)
			if len(buf) > max {
				tooLong, buf = true, nil
			}
		}
		if !isPrefix {
			if tooLong {
				return nil, ErrTooLong
			}
			return buf, nil
		}
	}
}

// ReadLine expone readLine para el lado del broker.
func ReadLine(r *bufio.Reader, max int) ([]byte, error) { return readLine(r, max) }
