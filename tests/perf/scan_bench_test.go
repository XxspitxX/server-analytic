// Package perf mide el rendimiento del análisis completo (SC-002): un servidor sintético con
// 2 000 paquetes y 50 000 archivos debe analizarse en < 10 min con 1 CPU y < 512 MB.
package perf

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"server-analytic/internal/detectors"
	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/detectors/registry"
	"server-analytic/internal/engine"
	"server-analytic/internal/engine/events"
	"server-analytic/internal/platform"
	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
)

func synthetic(t testing.TB) string {
	root := t.TempDir()
	w := func(p, data string) {
		full := filepath.Join(root, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("etc/os-release", "ID=debian\nVERSION_ID=12\nNAME=Debian\n")
	var st strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&st, "Package: pkg%04d\nStatus: install ok installed\nVersion: 1.%d-1\n\n", i, i%50)
		w(fmt.Sprintf("var/lib/dpkg/info/pkg%04d.list", i), fmt.Sprintf("/usr/bin/pkg%04d\n", i))
	}
	w("var/lib/dpkg/status", st.String())
	for i := 0; i < 50000; i++ {
		dir := []string{"usr/share/doc", "srv/app", "home/user/data", "var/www/html", "opt/tool", "etc/conf.d"}[i%6]
		w(fmt.Sprintf("%s/d%03d/f%05d.txt", dir, i%500, i), "contenido de prueba "+fmt.Sprint(i))
	}
	return root
}

func TestScanPerformance(t *testing.T) {
	if testing.Short() {
		t.Skip("prueba de rendimiento: omitida con -short")
	}
	root := synthetic(t)
	var pkgs []vulndbtest.Pkg
	for i := 0; i < 2000; i += 4 {
		pkgs = append(pkgs, vulndbtest.Pkg{Ecosystem: "Debian:12", Name: fmt.Sprintf("pkg%04d", i), Records: []vulndb.Record{{ID: fmt.Sprintf("DSA-%d", i), Severity: "high",
			Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: "9.0-1"}}}}}}})
	}
	db := vulndbtest.Open(t, vulndbtest.Spec{Pkgs: pkgs})
	env := detectortest.Env(t, root, platform.Host{}, db, detectortest.FakeSystem{})
	env.Options = detectors.Options{CPUs: 1}

	var peak uint64
	stop := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				runtime.ReadMemStats(&m)
				for {
					p := atomic.LoadUint64(&peak)
					if m.HeapInuse <= p || atomic.CompareAndSwapUint64(&peak, p, m.HeapInuse) {
						break
					}
				}
			}
		}
	}()
	prev := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(prev)
	start := time.Now()
	res := engine.Run(context.Background(), env, registry.All(), events.NewBus(), engine.Options{CPUs: 1, SkipLowerPriority: true, DefaultTimeout: 10 * time.Minute})
	el := time.Since(start)
	close(stop)
	t.Logf("análisis completo: %v · heap pico %d MB · estado %s", el.Round(time.Millisecond), atomic.LoadUint64(&peak)>>20, res.Status)
	for _, d := range res.Domains {
		t.Logf("  %-17s %s · %d hallazgos · %d elementos", d.Domain, d.Status, d.FindingsCount, d.ItemsInspected)
	}
	if el > 10*time.Minute {
		t.Fatalf("SC-002: %v > 10 min", el)
	}
	limit := uint64(512 << 20)
	if runtime.GOARCH == "386" || runtime.GOARCH == "arm" {
		limit = 256 << 20
	}
	if atomic.LoadUint64(&peak) > limit {
		t.Fatalf("memoria pico %d MB > %d MB", atomic.LoadUint64(&peak)>>20, limit>>20)
	}
}
