package live

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"

	rs "server-analytic/pkg/reportschema"
)

func barModel(width, pct int, eta *int64) model {
	return model{
		order: []string{rs.DomainMalware}, width: width, start: time.Now(),
		styles: map[string]lipgloss.Style{}, percent: pct, eta: eta,
		current: rs.DomainMalware, elapsed: 134 * time.Second,
	}
}

func TestProgressBarWide(t *testing.T) {
	eta := int64(80000)
	v := barModel(80, 63, &eta).progressBar()
	for _, want := range []string{"63%", "00:02:14 transcurrido", "~1m20s restantes", "█", "░"} {
		if !strings.Contains(v, want) {
			t.Fatalf("falta %q en %q", want, v)
		}
	}
	if lipgloss.Width(v) > 80 {
		t.Fatalf("la barra excede el ancho: %d", lipgloss.Width(v))
	}
}

func TestProgressBarNarrowKeepsPercent(t *testing.T) {
	eta := int64(80000)
	v := barModel(30, 63, &eta).progressBar()
	if !strings.Contains(v, "63%") || lipgloss.Width(v) > 30 {
		t.Fatalf("barra angosta: %q (%d)", v, lipgloss.Width(v))
	}
}

func TestProgressBarEstimating(t *testing.T) {
	v := barModel(80, 10, nil).progressBar()
	if !strings.Contains(v, "estimando…") {
		t.Fatalf("sin ETA debe decir estimando…: %q", v)
	}
}
