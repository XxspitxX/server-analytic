package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Message es un mensaje del chat (formato compatible con OpenAI).
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Client habla con un servidor compatible con OpenAI.
type Client struct {
	Name   string
	P      Provider
	Remote bool
	Host   string
	base   string
	hc     *http.Client
	key    string
	mu     sync.Mutex // protege model (el sondeo de estado y el chat corren a la vez)
	model  string
}

// MaxResponse limita la respuesta (1 MiB).
const MaxResponse = 1 << 20

// ErrTimeout indica que el proveedor tardó más que read-timeout-millis.
var ErrTimeout = errors.New("el servidor de IA tardó demasiado")

// New prepara el cliente: resuelve el host una vez, lo clasifica y, si es remoto sin
// allow-remote, lo rechaza.
func New(ctx context.Context, name string, p Provider, resolve Resolver, getenv func(string) string) (*Client, error) {
	u, err := url.Parse(p.BaseURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	ips, remote, err := Classify(ctx, host, resolve)
	if err != nil {
		return nil, err
	}
	if remote && !p.AllowRemote {
		for _, ip := range ips {
			if !IsLocal(ip) {
				return nil, RemoteError(name, ip)
			}
		}
	}
	// Se fija la primera IP verificada (si es remoto, todas fueron aceptadas por allow-remote).
	pin := ips[0]
	base := strings.TrimRight(u.String(), "/")
	if !strings.HasSuffix(base, "/v1") {
		base += "/v1"
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	c := &Client{Name: name, P: p, Remote: remote, Host: host, base: base, model: p.Model,
		hc: PinnedClient(pin, port, host, time.Duration(p.ConnectTimeoutMillis)*time.Millisecond, time.Duration(p.ReadTimeoutMillis)*time.Millisecond)}
	if p.APIKeyEnv != "" {
		c.key = getenv(p.APIKeyEnv)
	}
	return c, nil
}

// Pinned devuelve el destino fijado (para pruebas).
func (c *Client) Pinned() string { return c.base }

func (c *Client) req(ctx context.Context, method, path string, body []byte) (*http.Request, error) {
	r, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.key != "" {
		r.Header.Set("Authorization", "Bearer "+c.key)
	}
	return r, nil
}

// Status consulta /v1/models y devuelve los modelos disponibles.
func (c *Client) Status(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.P.ConnectTimeoutMillis+c.P.ReadTimeoutMillis)*time.Millisecond)
	defer cancel()
	r, err := c.req(ctx, http.MethodGet, "/models", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.hc.Do(r)
	if err != nil {
		return nil, friendly(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("el servidor de IA respondió %s", resp.Status)
	}
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxResponse)).Decode(&out); err != nil {
		return nil, errors.New("respuesta de /v1/models inválida")
	}
	var models []string
	for _, d := range out.Data {
		models = append(models, d.ID)
	}
	c.mu.Lock()
	if c.model == "" && len(models) > 0 {
		c.model = models[0]
	}
	c.mu.Unlock()
	return models, nil
}

// Model devuelve el modelo en uso.
func (c *Client) Model() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.model
}

func friendly(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return ErrTimeout
	}
	return fmt.Errorf("no se pudo conectar con el servidor de IA: %w", err)
}

// Body arma el cuerpo de /chat/completions (options primero; no pueden pisar model,
// messages ni stream, ya validado en la configuración).
func (c *Client) Body(messages []Message) ([]byte, error) {
	b := map[string]any{}
	for k, v := range c.P.Options {
		b[k] = v
	}
	b["model"] = c.Model()
	b["messages"] = messages
	b["stream"] = true
	if c.P.Temperature != nil {
		b["temperature"] = *c.P.Temperature
	}
	if c.P.MaxTokens != nil {
		b["max_tokens"] = *c.P.MaxTokens
	}
	if c.P.Seed != nil {
		b["seed"] = *c.P.Seed
	}
	return json.Marshal(b)
}

// Chat envía los mensajes y llama a onDelta con cada fragmento. Devuelve los bytes enviados.
func (c *Client) Chat(ctx context.Context, messages []Message, onDelta func(string)) (int, error) {
	if c.Model() == "" {
		if _, err := c.Status(ctx); err != nil {
			return 0, err
		}
	}
	body, err := c.Body(messages)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.P.ConnectTimeoutMillis)*time.Millisecond+3*time.Duration(c.P.ReadTimeoutMillis)*time.Millisecond)
	defer cancel()
	r, err := c.req(ctx, http.MethodPost, "/chat/completions", body)
	if err != nil {
		return 0, err
	}
	resp, err := c.hc.Do(r)
	if err != nil {
		return len(body), friendly(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return len(body), fmt.Errorf("el servidor de IA respondió %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return len(body), readStream(io.LimitReader(resp.Body, MaxResponse), onDelta)
}

// readStream lee SSE (data: {...}) o, si el servidor no hace streaming, un JSON único.
func readStream(r io.Reader, onDelta func(string)) error {
	br := bufio.NewReaderSize(r, 64<<10)
	first, _ := br.Peek(1)
	if len(first) == 1 && first[0] == '{' {
		var out struct {
			Choices []struct {
				Message Message `json:"message"`
			} `json:"choices"`
		}
		if err := json.NewDecoder(br).Decode(&out); err != nil {
			return errors.New("respuesta de la IA inválida")
		}
		if len(out.Choices) > 0 {
			onDelta(out.Choices[0].Message.Content)
		}
		return nil
	}
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 64<<10), MaxResponse)
	got := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			break
		}
		var ev struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(data), &ev) != nil {
			continue
		}
		for _, ch := range ev.Choices {
			if ch.Delta.Content != "" {
				got = true
				onDelta(ch.Delta.Content)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return friendly(err)
	}
	if !got {
		return errors.New("el servidor de IA devolvió una respuesta vacía")
	}
	return nil
}

// FirstIP es un ayudante para mostrar el destino.
func FirstIP(ips []netip.Addr) string {
	if len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}
