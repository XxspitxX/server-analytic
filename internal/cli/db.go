package cli

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"server-analytic/internal/i18n"
	"server-analytic/internal/outfs"
	"server-analytic/internal/vulndb"
)

func newDBCmd(g *Global) *cobra.Command {
	c := &cobra.Command{Use: "db", Short: i18n.T("cli.db.short")}
	c.AddCommand(&cobra.Command{
		Use: "status", Short: i18n.T("cli.db.status.short"), Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dataDir, _ := filepath.Abs(g.ResolvedDataDir())
			db, err := vulndb.OpenActive(dataDir)
			if err != nil {
				if errors.Is(err, vulndb.ErrNoDB) {
					fmt.Fprintf(cmd.OutOrStdout(), "No hay base de vulnerabilidades activa en %s.\nImporte una con: server-analytic db import <archivo.sadb>\n", dataDir)
					return &ExitError{Code: ExitNoDB}
				}
				return &ExitError{Code: ExitNoDB, Err: err}
			}
			defer func() { _ = db.Close() }()
			printManifest(cmd, db.Manifest(), db.AgeDays(), db.Stale())
			printIntelWarnings(cmd.OutOrStdout(), db.Warnings())
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "import <archivo.sadb>", Short: i18n.T("cli.db.import.short"), Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dataDir, _ := filepath.Abs(g.ResolvedDataDir())
			w, err := outfs.New(dataDir)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			m, err := vulndb.Import(w, dataDir, args[0], vulndb.TrustedPubKey(), version)
			if err != nil {
				return &ExitError{Code: ExitNoDB, Err: fmt.Errorf("importación rechazada: %w (la base anterior sigue activa)", err)}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Base %s importada y activada en %s\n", m.DBVersion, vulndb.ActiveDir(dataDir))
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "verify <archivo.sadb>", Short: i18n.T("cli.db.verify.short"), Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dataDir, _ := filepath.Abs(g.ResolvedDataDir())
			w, err := outfs.New(dataDir)
			if err != nil {
				return &ExitError{Code: ExitRuntime, Err: err}
			}
			m, err := vulndb.Verify(w, dataDir, args[0], vulndb.TrustedPubKey(), version)
			if err != nil {
				return &ExitError{Code: ExitNoDB, Err: fmt.Errorf("verificación fallida: %w", err)}
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Paquete válido:")
			printManifest(cmd, *m, m.AgeDays(nowFn()), m.AgeDays(nowFn()) > vulndb.StaleAfterDays)
			return nil
		},
	})
	return c
}

func printManifest(cmd *cobra.Command, m vulndb.Manifest, age int, stale bool) {
	out := cmd.OutOrStdout()
	st := ""
	if stale {
		st = " (DESACTUALIZADA)"
	}
	fmt.Fprintf(out, "Versión:      %s\nGenerada:     %s · %d días%s\nFormato:      %d\n", m.DBVersion, m.GeneratedAt, age, st, m.FormatVersion)
	var srcs []string
	total := 0
	for _, s := range m.Sources {
		srcs = append(srcs, fmt.Sprintf("%s (%d)", s.Name, s.Records))
		total += s.Records
	}
	fmt.Fprintf(out, "Fuentes:      %s\nRegistros:    %d\n", strings.Join(srcs, ", "), total)
	fmt.Fprintf(out, "Malware:      %d hashes · %d reglas YARA (%d descartadas)\n", m.Malware.HashCount, m.Malware.YaraRulesLoaded, m.Malware.YaraRulesDropped)
	printIntelCounters(out, m)
}

// intelEcosystems son los ecosistemas que se listan siempre en paquetes maliciosos (un
// ecosistema con 0 se muestra como 0, no se oculta: spec 006, supuestos).
var intelEcosystems = []string{"npm", "PyPI", "Go", "Maven", "RubyGems", "Packagist", "NuGet", "crates.io", "Pub"}

// printIntelCounters muestra los contadores de la ficha del malware (spec 006, T024).
func printIntelCounters(out io.Writer, m vulndb.Manifest) {
	src := m.Malware.FamilySource
	if src == "" {
		src = "none"
	}
	fmt.Fprintln(out, i18n.T("db.intel.families", m.Malware.Families, m.Malware.CuratedFamilies, src, m.Malware.RulesMapped))
	var parts []string
	seen := map[string]bool{}
	for _, eco := range intelEcosystems {
		parts = append(parts, fmt.Sprintf("%s %d", eco, m.Malware.MaliciousPackages[eco]))
		seen[eco] = true
	}
	var extra []string
	for eco := range m.Malware.MaliciousPackages {
		if !seen[eco] {
			extra = append(extra, eco)
		}
	}
	sort.Strings(extra)
	for _, eco := range extra {
		parts = append(parts, fmt.Sprintf("%s %d", eco, m.Malware.MaliciousPackages[eco]))
	}
	fmt.Fprintln(out, i18n.T("db.intel.malicious", strings.Join(parts, " · ")))
}

// printIntelWarnings muestra los avisos de carga de la base.
func printIntelWarnings(out io.Writer, warnings []string) {
	for _, w := range warnings {
		if k := "db.intel.warn." + w; i18n.Has(k) {
			fmt.Fprintln(out, i18n.T(k))
		} else {
			fmt.Fprintln(out, "Aviso: "+w)
		}
	}
}
