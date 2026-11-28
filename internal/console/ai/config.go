// Package ai es la IA opcional de la consola (constitución I, "IA opcional"; spec 008 US4):
// configuración YAML estricta, clasificación local/remota con la IP fijada, cliente compatible
// con OpenAI y armado del prompt con los datos del sistema separados de las instrucciones.
package ai

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Provider es un servidor de IA declarado en el YAML.
type Provider struct {
	Transport            string         `yaml:"transport"`
	BaseURL              string         `yaml:"base-url"`
	Model                string         `yaml:"model"`
	ConnectTimeoutMillis int            `yaml:"connect-timeout-millis"`
	ReadTimeoutMillis    int            `yaml:"read-timeout-millis"`
	Temperature          *float64       `yaml:"temperature"`
	MaxTokens            *int           `yaml:"max-tokens"`
	Seed                 *int           `yaml:"seed"`
	Options              map[string]any `yaml:"options"`
	AllowRemote          bool           `yaml:"allow-remote"`
	APIKeyEnv            string         `yaml:"api-key-env"`
}

// ConsoleSection son las opciones de la consola.
type ConsoleSection struct {
	IdleMinutes int   `yaml:"idle-minutes"`
	Port        int   `yaml:"port"`
	OpenBrowser *bool `yaml:"open-browser"`
}

// AISection es la sección ai.
type AISection struct {
	Provider     string              `yaml:"provider"`
	ContextChars int                 `yaml:"context-chars"`
	Providers    map[string]Provider `yaml:"providers"`
}

// Config es console.yaml.
type Config struct {
	Console ConsoleSection `yaml:"console"`
	AI      AISection      `yaml:"ai"`
}

// Valores por defecto.
const (
	DefaultIdleMinutes  = 30
	DefaultContextChars = 24000
	DefaultConnectMS    = 5000
	DefaultReadMS       = 60000
)

// Defaults devuelve la configuración sin archivo: sin IA.
func Defaults() *Config {
	t := true
	return &Config{Console: ConsoleSection{IdleMinutes: DefaultIdleMinutes, OpenBrowser: &t}, AI: AISection{ContextChars: DefaultContextChars}}
}

// DefaultPath es la ubicación por defecto según el sistema.
func DefaultPath(goos string, getenv func(string) string, home string) string {
	switch goos {
	case "windows":
		if a := getenv("APPDATA"); a != "" {
			return filepath.Join(a, "server-analytic", "console.yaml")
		}
		return filepath.Join(home, "AppData", "Roaming", "server-analytic", "console.yaml")
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "server-analytic", "console.yaml")
	default:
		if x := getenv("XDG_CONFIG_HOME"); x != "" && filepath.IsAbs(x) {
			return filepath.Join(x, "server-analytic", "console.yaml")
		}
		return filepath.Join(home, ".config", "server-analytic", "console.yaml")
	}
}

// ResolvePath elige el archivo: --config > SA_CONSOLE_CONFIG > ubicación por defecto. explicit
// indica si el operador lo pidió (entonces que falte es un error).
func ResolvePath(flagPath, goos string, getenv func(string) string, home string) (path string, explicit bool) {
	if flagPath != "" {
		return flagPath, true
	}
	if e := getenv("SA_CONSOLE_CONFIG"); e != "" {
		return e, true
	}
	return DefaultPath(goos, getenv, home), false
}

var reEnvName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// Load lee y valida el archivo. Si no existe y no fue pedido de forma explícita, devuelve la
// configuración por defecto (sin IA). Ante cualquier error devuelve (nil, error): nunca
// valores parciales.
func Load(path string, explicit bool) (*Config, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- archivo de configuración del propio operador
	if errors.Is(err, os.ErrNotExist) && !explicit {
		return Defaults(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return Parse(path, b)
}

// Parse decodifica y valida el YAML (modo estricto: campos desconocidos son error).
func Parse(name string, b []byte) (*Config, error) {
	c := Defaults()
	c.Console.OpenBrowser = nil
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %s", name, cleanYAMLErr(err))
	}
	if c.Console.OpenBrowser == nil {
		t := true
		c.Console.OpenBrowser = &t
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return c, nil
}

func cleanYAMLErr(err error) string {
	return strings.TrimPrefix(err.Error(), "yaml: ")
}

func rng(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s fuera de rango (%d–%d)", name, lo, hi)
	}
	return nil
}

func (c *Config) validate() error {
	if c.Console.IdleMinutes == 0 {
		c.Console.IdleMinutes = DefaultIdleMinutes
	}
	if err := rng("console.idle-minutes", c.Console.IdleMinutes, 5, 480); err != nil {
		return err
	}
	if err := rng("console.port", c.Console.Port, 0, 65535); err != nil {
		return err
	}
	if c.AI.ContextChars == 0 {
		c.AI.ContextChars = DefaultContextChars
	}
	if err := rng("ai.context-chars", c.AI.ContextChars, 2000, 200000); err != nil {
		return err
	}
	for name, p := range c.AI.Providers {
		if err := validateProvider(name, &p); err != nil {
			return err
		}
		c.AI.Providers[name] = p
	}
	if c.AI.Provider != "" {
		if _, ok := c.AI.Providers[c.AI.Provider]; !ok {
			return fmt.Errorf("ai.provider: %q no está en ai.providers", c.AI.Provider)
		}
	}
	return nil
}

func validateProvider(name string, p *Provider) error {
	pre := "ai.providers." + name + "."
	if p.Transport == "" {
		p.Transport = "openai"
	}
	if p.Transport != "openai" {
		return fmt.Errorf("%stransport no soportado (%q): solo openai", pre, p.Transport)
	}
	u, err := url.Parse(p.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%sbase-url inválida (%q): use http(s)://host[:puerto][/ruta], sin usuario, contraseña, query ni fragmento", pre, p.BaseURL)
	}
	if p.ConnectTimeoutMillis == 0 {
		p.ConnectTimeoutMillis = DefaultConnectMS
	}
	if p.ReadTimeoutMillis == 0 {
		p.ReadTimeoutMillis = DefaultReadMS
	}
	if err := rng(pre+"connect-timeout-millis", p.ConnectTimeoutMillis, 100, 60000); err != nil {
		return err
	}
	if err := rng(pre+"read-timeout-millis", p.ReadTimeoutMillis, 1000, 600000); err != nil {
		return err
	}
	if p.Temperature != nil && (*p.Temperature < 0 || *p.Temperature > 2) {
		return fmt.Errorf("%stemperature fuera de rango (0–2)", pre)
	}
	if p.MaxTokens != nil {
		if err := rng(pre+"max-tokens", *p.MaxTokens, 16, 32768); err != nil {
			return err
		}
	}
	for _, k := range []string{"model", "messages", "stream"} {
		if _, ok := p.Options[k]; ok {
			return fmt.Errorf("%soptions no puede cambiar %s", pre, k)
		}
	}
	if p.APIKeyEnv != "" && !reEnvName.MatchString(p.APIKeyEnv) {
		return fmt.Errorf("%sapi-key-env debe ser un nombre de variable (MAYÚSCULAS_Y_GUIONES_BAJOS)", pre)
	}
	return nil
}

// Active devuelve el proveedor elegido (nil si no hay IA).
func (c *Config) Active() (string, *Provider) {
	if c == nil || c.AI.Provider == "" {
		return "", nil
	}
	p := c.AI.Providers[c.AI.Provider]
	return c.AI.Provider, &p
}
