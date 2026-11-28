package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"server-analytic/internal/i18n"
	"server-analytic/internal/platform"
	"server-analytic/internal/sysfs"
	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
)

func newDoctorCmd(g *Global) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: i18n.T("cli.doctor.short"),
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			h := platform.Detect(sysfs.Host())
			fmt.Fprintf(out, "Sistema:        %s %s (%s)\n", h.OSName, h.OSVersion, h.OSFamily)
			if h.IsLinux() {
				mode := "reconocida"
				if h.Distro.Family == "generic" {
					mode = "NO reconocida: se usará el modo genérico"
				}
				fmt.Fprintf(out, "Distribución:   %s (familia %s, %s)\n", h.Distro.Pretty, h.Distro.Family, mode)
				fmt.Fprintf(out, "Ecosistema OSV: %s\n", h.Distro.Ecosystem)
			}
			fmt.Fprintf(out, "Kernel:         %s\n", h.Kernel)
			fmt.Fprintf(out, "Arquitectura:   %s · entorno %s\n", h.Arch, h.Environment)
			if h.Environment == "crostini" {
				fmt.Fprintln(out, "                ChromeOS (entorno Linux): el análisis cubre solo el contenedor Linux, no ChromeOS.")
			}
			fmt.Fprintf(out, "Privilegios:    %s\n", h.Privilege)
			if h.Privilege == rs.PrivilegeLimited {
				fmt.Fprintln(out, "                Sin administrador quedarán limitados: cuentas (shadow/sudoers), procesos y puertos de otros usuarios, malware y archivos de otros usuarios.")
			}
			dataDir, _ := filepath.Abs(g.ResolvedDataDir())
			db, err := vulndb.OpenActive(dataDir)
			if err != nil {
				fmt.Fprintf(out, "Base de vulns:  no disponible en %s (%v)\n", dataDir, err)
			} else {
				m := db.Manifest()
				st := ""
				if db.Stale() {
					st = " · DESACTUALIZADA"
				}
				fmt.Fprintf(out, "Base de vulns:  %s (%d días%s) en %s\n", m.DBVersion, db.AgeDays(), st, dataDir)
				printIntelCounters(out, m)
				printIntelWarnings(out, db.Warnings())
				_ = db.Close()
			}
			if vulndb.TrustedPubKey() == "" {
				fmt.Fprintln(out, "                Aviso: este binario no tiene llave pública compilada; no podrá importar bases (compile con SA_DB_PUBKEY).")
			}
			outDir, _ := filepath.Abs(g.OutputDir)
			wr := "sí"
			if !writableDir(filepath.Dir(outDir)) && !writableDir(outDir) {
				wr = "NO"
			}
			free := "desconocido"
			if f, ok := freeBytes(filepath.Dir(outDir)); ok {
				free = humanBytes(f)
			}
			fmt.Fprintf(out, "Salida:         %s (escribible: %s, libre: %s)\n", outDir, wr, free)
			if below, why := platform.BelowMainMinimums(h); below {
				fmt.Fprintln(out, "Compatibilidad: "+i18n.T("warn.below_minimums", why))
			} else {
				fmt.Fprintln(out, "Compatibilidad: OK para el binario principal")
			}
			fmt.Fprintf(out, "Versión:        server-analytic %s (%s, commit %s)\n", version, Flavor, commit)
			_ = strings.TrimSpace
			return nil
		},
	}
}
