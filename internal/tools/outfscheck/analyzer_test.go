package outfscheck_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"server-analytic/internal/tools/outfscheck"
)

func TestAnalyzer(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), outfscheck.Analyzer, "bad", "server-analytic/internal/outfs", "server-analytic/internal/apply", "server-analytic/internal/applyx", "server-analytic/internal/desktop")
}
