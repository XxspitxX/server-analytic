package console

import (
	"os"
	"runtime"
	"time"

	"server-analytic/internal/console/ai"
)

// cfgWrap es la configuración efectiva (YAML + opciones de la línea de comando).
type cfgWrap struct {
	c *ai.Config
}

// loadConfig lee console.yaml (--config > SA_CONSOLE_CONFIG > ubicación por defecto). Si tiene
// errores, devuelve la configuración por defecto (sin IA) y el error para mostrarlo: nunca
// valores parciales (FR-027).
func loadConfig(o options) (cfgWrap, error) {
	home, _ := os.UserHomeDir()
	path, explicit := ai.ResolvePath(o.config, runtime.GOOS, os.Getenv, home)
	c, err := ai.Load(path, explicit)
	if err != nil {
		return cfgWrap{c: ai.Defaults()}, err
	}
	return cfgWrap{c: c}, nil
}

func (w cfgWrap) port(flagPort int) int {
	if flagPort != 0 {
		return flagPort
	}
	return w.c.Console.Port
}

func (w cfgWrap) idle(flagIdle int) time.Duration {
	m := w.c.Console.IdleMinutes
	if flagIdle != 0 {
		m = flagIdle
	}
	if m == 0 {
		m = ai.DefaultIdleMinutes
	}
	return time.Duration(m) * time.Minute
}

func (w cfgWrap) openBrowser() bool {
	return w.c.Console.OpenBrowser == nil || *w.c.Console.OpenBrowser
}
