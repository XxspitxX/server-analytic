package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type report struct {
	Status  string `json:"status"`
	Summary struct {
		BySeverity struct {
			Critical int `json:"critical"`
			High     int `json:"high"`
			Medium   int `json:"medium"`
			Low      int `json:"low"`
			Info     int `json:"info"`
		} `json:"by_severity"`
	} `json:"summary"`
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: scansummary <report.json | output folder>")
		return 10
	}
	path, err := resolve(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "cannot read report: %v\n", err)
		return 1
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- ruta indicada por el operador; solo lectura
	if err != nil {
		fmt.Fprintf(stderr, "cannot read report: %v\n", err)
		return 1
	}
	var r report
	if err := json.Unmarshal(b, &r); err != nil {
		fmt.Fprintf(stderr, "cannot read report: %v\n", err)
		return 1
	}
	s := r.Summary.BySeverity
	fmt.Fprintf(stdout, "Scan finished (status: %s)\n", r.Status)
	fmt.Fprintf(stdout, "  Critical %d · High %d · Medium %d · Low %d · Info %d\n", s.Critical, s.High, s.Medium, s.Low, s.Info)
	fmt.Fprintf(stdout, "  Report: %s\n", filepath.Join(filepath.Dir(path), "report.html"))
	return 0
}

// resolve accepts a report.json or an output folder; for a folder it picks the most recently
// modified */report.json.
func resolve(p string) (string, error) {
	st, err := os.Stat(p) // #nosec G703 -- ruta indicada por el operador; solo lectura
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return p, nil
	}
	matches, _ := filepath.Glob(filepath.Join(p, "*", "report.json"))
	best, bestT := "", int64(0)
	for _, m := range matches {
		if fi, err := os.Stat(m); err == nil && fi.ModTime().UnixNano() > bestT { // #nosec G703 -- dentro de la carpeta indicada
			best, bestT = m, fi.ModTime().UnixNano()
		}
	}
	if best == "" {
		return "", fmt.Errorf("no report.json in %s", p)
	}
	return best, nil
}
