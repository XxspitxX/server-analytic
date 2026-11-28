// Package dbbuilder implementa server-analytic-db: descarga de fuentes, normalización,
// construcción del índice y firma del paquete .sadb. Es el ÚNICO código del proyecto que
// usa la red y nunca se incluye en el binario del escáner (constitución, Principio I).
package dbbuilder

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"server-analytic/dbbuilder/sources"
	"server-analytic/internal/vulndb"
)

// Execute ejecuta la CLI del builder y devuelve el código de salida.
func Execute() int {
	root := &cobra.Command{
		Use:           "server-analytic-db",
		Short:         "Construye y firma la base de vulnerabilidades offline (.sadb). Solo para la estación con internet.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(keygenCmd(), buildCmd(), inspectCmd(), signCmd(), sourcesCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

func keygenCmd() *cobra.Command {
	var out string
	c := &cobra.Command{
		Use:   "keygen",
		Short: "Genera el par de llaves minisign para firmar la base",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := os.Stat(out + ".key"); err == nil {
				return fmt.Errorf("%s.key ya existe: no se sobrescribe", out)
			}
			pub, priv, err := vulndb.GenerateKey()
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(out+".key", []byte(priv), 0o600); err != nil {
				return err
			}
			if err := os.WriteFile(out+".pub", []byte("untrusted comment: server-analytic vulndb public key\n"+pub+"\n"), 0o644); err != nil { // #nosec G306 -- llave pública
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Llaves creadas:\n  privada: %s.key (guárdela en lugar seguro; no la copie a los servidores)\n  pública: %s.pub\nCompile el escáner con: make build SA_DB_PUBKEY=%s\n", out, out, pub)
			return nil
		},
	}
	c.Flags().StringVar(&out, "out", "keys/sa-db", "prefijo de los archivos de llaves")
	return c
}

func buildCmd() *cobra.Command {
	var out, key, srcList, cacheDir, minTool, abusechKey string
	var months int
	var strict bool
	c := &cobra.Command{
		Use:   "build",
		Short: "Descarga las fuentes, construye el índice y firma el .sadb",
		Example: "  server-analytic-db build --out dist/db/latest.sadb --key keys/sa-db.key\n" +
			"  server-analytic-db build --sources osv:Debian,osv:Ubuntu,kev,epss,eol --out debian.sadb --key keys/sa-db.key",
		RunE: func(cmd *cobra.Command, _ []string) error {
			priv, err := os.ReadFile(key)
			if err != nil {
				return fmt.Errorf("llave privada: %w", err)
			}
			srcs, err := parseSources(srcList, months)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			b := NewBuilder()
			log := func(s string) { fmt.Fprintln(cmd.ErrOrStderr(), s) }
			ft := NewHTTPFetcher(cacheDir)
			ft.AuthKey = abusechKey // opcional; si está vacío usa ABUSECH_AUTH_KEY
			if err := b.CollectWith(ctx, ft, srcs, log, strict); err != nil {
				return err
			}
			if len(b.Failed()) > 0 {
				log("AVISO: la base se construyó SIN estas fuentes: " + strings.Join(b.Failed(), ", "))
			}
			m, err := b.Write(Options{Out: out, PrivateKey: string(priv), MinToolVersion: minTool})
			if err != nil {
				return err
			}
			printManifest(cmd, m)
			return nil
		},
	}
	f := c.Flags()
	f.StringVar(&out, "out", "dist/db/latest.sadb", "archivo .sadb de salida")
	f.StringVar(&key, "key", "keys/sa-db.key", "llave privada minisign")
	f.StringVar(&srcList, "sources", "all", "fuentes: all o lista (osv, osv:<Ecosistema>, kev, epss, eol, arch, alas, elsa, msrc, malwarebazaar, yara)")
	f.StringVar(&cacheDir, "cache-dir", filepath.Join(os.TempDir(), "server-analytic-db-cache"), "caché de descargas")
	f.StringVar(&abusechKey, "abusech-key", "", "Auth-Key de abuse.ch para MalwareBazaar (opcional; evita el fallo/retardo de esa fuente). Si se omite, se usa la variable ABUSECH_AUTH_KEY. Obtenla gratis en https://auth.abuse.ch/")
	f.StringVar(&minTool, "min-tool-version", "1.0.0", "versión mínima del escáner que puede usar esta base")
	f.IntVar(&months, "msrc-months", 12, "meses de boletines de Microsoft a incluir")
	f.BoolVar(&strict, "strict", false, "abortar si alguna fuente falla (por defecto se omite y se avisa)")
	return c
}

func parseSources(list string, months int) ([]sources.Source, error) {
	all := []sources.Source{sources.OSV{}, sources.ALAS{}, sources.ELSA{}, sources.Arch{}, sources.MSRC{Months: months},
		sources.KEV{}, sources.EPSS{}, sources.EOL{}, sources.MalwareBazaar{}, sources.Yara{}}
	if list == "" || list == "all" {
		return all, nil
	}
	var out []sources.Source
	var ecos []string
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(s)
		switch {
		case strings.HasPrefix(s, "osv:"):
			ecos = append(ecos, strings.TrimPrefix(s, "osv:"))
		case s == "osv":
			out = append(out, sources.OSV{})
		case s == "kev":
			out = append(out, sources.KEV{})
		case s == "epss":
			out = append(out, sources.EPSS{})
		case s == "eol":
			out = append(out, sources.EOL{})
		case s == "arch":
			out = append(out, sources.Arch{})
		case s == "alas":
			out = append(out, sources.ALAS{})
		case s == "elsa":
			out = append(out, sources.ELSA{})
		case s == "msrc":
			out = append(out, sources.MSRC{Months: months})
		case s == "malwarebazaar":
			out = append(out, sources.MalwareBazaar{})
		case s == "yara":
			out = append(out, sources.Yara{})
		default:
			return nil, fmt.Errorf("fuente desconocida: %s", s)
		}
	}
	if len(ecos) > 0 {
		out = append([]sources.Source{sources.OSV{Ecosystems: ecos}}, out...)
	}
	return out, nil
}

// signCmd firma un archivo cualquiera (p. ej. el SHA256SUMS del paquete de distribución) con
// una llave minisign y escribe <archivo>.minisig, compatible con `minisign -V`.
// Mensajes en inglés: lo usa scripts/package.sh (spec 002, FR-013).
func signCmd() *cobra.Command {
	var key string
	var force bool
	c := &cobra.Command{
		Use:   "sign --key <file.key> <file>",
		Short: "Sign a file with a minisign key (writes <file>.minisig)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if key == "" {
				return fmt.Errorf("missing --key")
			}
			priv, err := os.ReadFile(key) // #nosec G304 -- llave indicada por el operador
			if err != nil {
				return fmt.Errorf("cannot read key: %w", err)
			}
			data, err := os.ReadFile(args[0]) // #nosec G304 -- archivo indicado por el operador
			if err != nil {
				return fmt.Errorf("cannot read file: %w", err)
			}
			out := args[0] + ".minisig"
			if _, err := os.Stat(out); err == nil && !force {
				return fmt.Errorf("%s already exists (use --force to overwrite)", out)
			}
			sig, err := vulndb.Sign(string(priv), data, "server-analytic release "+filepath.Base(args[0]))
			if err != nil {
				return fmt.Errorf("cannot sign: %w", err)
			}
			if err := os.WriteFile(out, sig, 0o644); err != nil { // #nosec G306 G703 -- una firma es pública; ruta indicada por el operador
				return fmt.Errorf("cannot write signature: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Signed: %s\n", out)
			return nil
		},
	}
	c.Flags().StringVar(&key, "key", "", "minisign private key file")
	c.Flags().BoolVar(&force, "force", false, "overwrite an existing signature")
	c.SilenceUsage = true
	c.SilenceErrors = true
	return c
}

func inspectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "inspect <archivo.sadb>",
		Short: "Muestra el manifest de un paquete (sin verificar la firma)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pub := os.Getenv("SA_DB_PUBKEY")
			if pub == "" {
				if b, err := os.ReadFile("keys/sa-db.pub"); err == nil {
					pub = string(b)
				}
			}
			bd, err := vulndb.ReadBundle(args[0], pub, "dev")
			if err != nil {
				return err
			}
			printManifest(cmd, &bd.Manifest)
			return nil
		},
	}
}

func printManifest(cmd *cobra.Command, m *vulndb.Manifest) {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Base %s (formato %d) generada %s\n", m.DBVersion, m.FormatVersion, m.GeneratedAt)
	for _, s := range m.Sources {
		fmt.Fprintf(out, "  %-28s %8d registros\n", s.Name, s.Records)
	}
	fmt.Fprintf(out, "Malware: %d hashes · reglas YARA cargadas %d · descartadas %d\n", m.Malware.HashCount, m.Malware.YaraRulesLoaded, m.Malware.YaraRulesDropped)
	var total int64
	for _, f := range m.Files {
		total += f.Size
	}
	fmt.Fprintf(out, "Tamaño comprimido: %.1f MB\n", float64(total)/(1<<20))
}

// sourcesCmd lista las fuentes de reglas conocidas y cuáles están habilitadas (spec 015, FR-003/
// FR-004). Es un listado offline: no descarga nada. --sources acota qué está habilitado (igual que
// en build); por defecto, todas.
func sourcesCmd() *cobra.Command {
	var srcList string
	c := &cobra.Command{
		Use:   "sources",
		Short: "Lista las fuentes de reglas y cuáles están habilitadas (no descarga nada)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			enabled, err := enabledSet(srcList)
			if err != nil {
				return err
			}
			cmd.Println("Fuentes de reglas (habilitadas según --sources / configuración):")
			for _, s := range knownSources {
				mark := " "
				if enabled[s.name] {
					mark = "x"
				}
				cmd.Printf("  [%s] %-14s %s\n", mark, s.name, s.desc)
			}
			cmd.Println("\nSin configuración se usan todas. Habilitar/deshabilitar: --sources (p. ej. --sources osv,kev,yara) o DB_SOURCES.")
			return nil
		},
	}
	c.Flags().StringVar(&srcList, "sources", "all", "fuentes habilitadas: all o lista (osv, kev, epss, eol, arch, alas, elsa, msrc, malwarebazaar, yara)")
	return c
}

// knownSources describe cada fuente de reglas para el listado (FR-003). El orden es estable.
var knownSources = []struct{ name, desc string }{
	{"osv", "Avisos de CVE por ecosistema (OSV)"},
	{"alas", "Avisos de Amazon Linux (ALAS)"},
	{"elsa", "Avisos de Oracle Linux (ELSA)"},
	{"arch", "Avisos de Arch Linux"},
	{"msrc", "Boletines de seguridad de Microsoft (MSRC)"},
	{"kev", "Catálogo de explotación conocida (CISA KEV)"},
	{"epss", "Puntuación de probabilidad de explotación (EPSS)"},
	{"eol", "Fin de soporte de sistemas (endoflife.date)"},
	{"malwarebazaar", "Hashes de malware recientes (abuse.ch)"},
	{"yara", "Reglas YARA (YARA-Forge)"},
}

// enabledSet traduce la lista de --sources a un conjunto de tokens habilitados (los mismos que
// conoce build). "all"/"" = todas. Parsea los tokens directamente (el Name() de cada Source es un
// nombre de display, p. ej. "yara-forge", que no coincide con el token del CLI).
func enabledSet(list string) (map[string]bool, error) {
	out := map[string]bool{}
	valid := map[string]bool{}
	for _, s := range knownSources {
		valid[s.name] = true
	}
	if list == "" || list == "all" {
		return valid, nil
	}
	for _, tok := range strings.Split(list, ",") {
		tok = strings.TrimSpace(tok)
		if strings.HasPrefix(tok, "osv:") { // osv:<eco> cuenta como "osv"
			tok = "osv"
		}
		if !valid[tok] {
			return nil, fmt.Errorf("fuente desconocida: %s", tok)
		}
		out[tok] = true
	}
	return out, nil
}
