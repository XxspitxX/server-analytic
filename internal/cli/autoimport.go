package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"server-analytic/internal/outfs"
	"server-analytic/internal/vulndb"
)

// bundleCandidates busca paquetes .sadb junto al ejecutable, en ../base y en el directorio
// actual (estructura del zip de distribución).
func bundleCandidates() []string {
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		dirs = append(dirs, d, filepath.Join(d, "base"), filepath.Join(d, "..", "base"))
	}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd, filepath.Join(wd, "base"))
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range dirs {
		m, _ := filepath.Glob(filepath.Join(d, "*.sadb"))
		for _, f := range m {
			if abs, err := filepath.Abs(f); err == nil && !seen[abs] {
				seen[abs] = true
				out = append(out, abs)
			}
		}
	}
	sort.Strings(out)
	return out
}

// autoImport importa la base .sadb incluida en el paquete si no hay base activa o si es
// distinta y más nueva. La firma se verifica igual que en "db import"; si falla, se avisa y
// se sigue con la base anterior (o sin base).
func autoImport(w *outfs.Writer, dataDir string, log io.Writer) {
	cands := bundleCandidates()
	if len(cands) == 0 {
		return
	}
	var activeGen string
	if db, err := vulndb.OpenActive(dataDir); err == nil {
		m := db.Manifest()
		activeGen = m.GeneratedAt
		_ = db.Close()
	}
	var best *vulndb.Bundle
	var bestPath string
	for _, c := range cands {
		b, err := vulndb.ReadBundle(c, vulndb.TrustedPubKey(), version)
		if err != nil {
			fmt.Fprintf(log, "AVISO: se ignora %s: %v\n", c, err)
			continue
		}
		if best == nil || b.Manifest.GeneratedAt > best.Manifest.GeneratedAt {
			best, bestPath = b, c
		}
	}
	if best == nil || (activeGen != "" && best.Manifest.GeneratedAt <= activeGen) {
		return
	}
	m, err := vulndb.Import(w, dataDir, bestPath, vulndb.TrustedPubKey(), version)
	if err != nil {
		fmt.Fprintf(log, "AVISO: no se pudo importar %s: %v\n", bestPath, err)
		return
	}
	fmt.Fprintf(log, "Base de vulnerabilidades %s importada automáticamente desde %s\n", m.DBVersion, filepath.Base(bestPath))
}
