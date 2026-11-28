package vulndbtest

import "server-analytic/internal/vulndb"

// DepFix devuelve los paquetes de prueba de la spec 007: la 1.0.0 vulnerable y la 1.1.0
// corregida de sa-demo-* en cada ecosistema, más dos avisos sobre el mismo módulo Go con
// versiones corregidas distintas (una pseudo-versión) para probar la versión única (R6).
// osEcos son los ecosistemas de SO en los que se publica sa-demo-bin (por ejemplo
// "Debian:12", "Alpine:v3.20", "Rocky Linux:9").
func DepFix(osEcos ...string) []Pkg {
	rec := func(id string, fixed string) []vulndb.Record {
		return []vulndb.Record{{ID: id, Severity: "high", Summary: "vulnerabilidad de prueba (spec 007)",
			Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}
	}
	pkgs := []Pkg{
		{Ecosystem: "PyPI", Name: "sa-demo-py", Records: rec("SA-TEST-PY-0001", "1.1.0")},
		{Ecosystem: "npm", Name: "sa-demo-js", Records: rec("SA-TEST-JS-0001", "1.1.0")},
		{Ecosystem: "npm", Name: "sa-demo-dep", Records: rec("SA-TEST-JS-0002", "1.1.0")},
		{Ecosystem: "Go", Name: "example.com/sademo/lib", Records: rec("SA-TEST-GO-0001", "1.1.0")},
		{Ecosystem: "Go", Name: "golang.org/x/crypto", Records: append(
			rec("SA-TEST-GO-0002", "0.52.0"), rec("SA-TEST-GO-0003", "0.58.1-0.20261009181718-2f1f834330b2")...)},
	}
	for _, e := range osEcos {
		pkgs = append(pkgs, Pkg{Ecosystem: e, Name: "sa-demo-bin", Records: rec("SA-TEST-OS-0001", "1.1.0")})
	}
	return pkgs
}
