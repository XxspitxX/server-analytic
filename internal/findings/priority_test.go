package findings

import (
	"testing"

	rs "server-analytic/pkg/reportschema"
)

func ptr(f float64) *float64 { return &f }

func TestScore(t *testing.T) {
	cases := []struct {
		name string
		f    rs.Finding
		want int
	}{
		{"critical base", rs.Finding{Severity: rs.SeverityCritical}, 40},
		{"high base", rs.Finding{Severity: rs.SeverityHigh}, 30},
		{"medium base", rs.Finding{Severity: rs.SeverityMedium}, 20},
		{"low base", rs.Finding{Severity: rs.SeverityLow}, 10},
		{"info base", rs.Finding{Severity: rs.SeverityInfo}, 0},
		{"kev", rs.Finding{Severity: rs.SeverityHigh, KnownExploited: true}, 50},
		{"epss", rs.Finding{Severity: rs.SeverityHigh, EPSS: ptr(1)}, 45},
		{"exposed", rs.Finding{Severity: rs.SeverityHigh, Exposure: rs.ExposureNetwork}, 45},
		{"process", rs.Finding{Severity: rs.SeverityHigh, ProcessActive: true}, 40},
		{"threat", rs.Finding{Severity: rs.SeverityHigh, ConfirmedThreat: true}, 40},
		{"clamp", rs.Finding{Severity: rs.SeverityCritical, KnownExploited: true, EPSS: ptr(1),
			Exposure: rs.ExposureNetwork, ProcessActive: true, ConfirmedThreat: true}, 100},
	}
	for _, c := range cases {
		if got := Score(&c.f); got != c.want {
			t.Errorf("%s: score=%d want %d", c.name, got, c.want)
		}
	}
}

func TestBand(t *testing.T) {
	cases := map[int]string{100: "P1", 70: "P1", 69: "P2", 50: "P2", 49: "P3", 25: "P3", 24: "P4", 0: "P4"}
	for s, want := range cases {
		if got := Band(s); got != want {
			t.Errorf("Band(%d)=%s want %s", s, got, want)
		}
	}
}
