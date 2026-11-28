#!/bin/sh
# Pruebas del menú make (specs/002-simplified-menu/contracts/menu-and-targets.md). Ejecutar desde la raíz del repo.
set -u
fail=0
check() { if eval "$2"; then echo "ok   - $1"; else echo "FAIL - $1"; fail=1; fi; }

check "0 sale con código 0" 'printf "0\n" | make >/dev/null 2>&1'
check "opción inválida avisa" 'printf "99\n0\n" | make 2>&1 | grep -q "Invalid option .99.\. Choose 1, 2, 3, 4, 5 or 0\."'
check "menú con opciones en inglés, sin fix" 'out=$(printf "0\n" | make 2>&1) && echo "$out" | grep -q "1) Build package for servers" && echo "$out" | grep -q "2) Scan this machine" && echo "$out" | grep -q "3) Update the vulnerability database" && echo "$out" | grep -q "4) Refresh rules database" && echo "$out" | grep -q "5) List rule sources" && ! echo "$out" | grep -q "Fix problems" && echo "$out" | grep -q "0) Exit" && [ "$(echo "$out" | grep -cE "^ +[0-9]+\)")" = 6 ]'
check "6 no es una opción" 'printf "6\n0\n" | make 2>&1 | grep -q "Invalid option .6.\."'
check "opción 3 es válida (instala la base creada, no pide ruta)" '! printf "3\n0\n" | make 2>&1 | grep -q "Invalid option .3."'
for t in package analyze fix paquete build build-all test test-integration lint vuln-check verify-nonet validate scan report guide fleet db-build db-refresh db-update db-sources dist release clean; do
  check "help lista $t" "make help 2>/dev/null | grep '^  $t ' >/dev/null"
done
check "fleet sin DIR falla con mensaje" '! make fleet >/tmp/sa-fleet.$$ 2>&1 && grep -q "Indique la carpeta" /tmp/sa-fleet.$$'
check "report sin reportes falla con mensaje" '! make report OUT_DIR=/nonexistent-sa >/tmp/sa-rep.$$ 2>&1 && grep -q "No hay reportes" /tmp/sa-rep.$$'
check "report con INPUT genera HTML y MD" 'd=$(mktemp -d) && cp testdata/golden/report-minimal.json "$d/report.json" && make report INPUT="$d/report.json" >/dev/null 2>&1 && [ -f "$d/report.html" ] && [ -f "$d/report.md" ]'
rm -f /tmp/sa-fleet.$$ /tmp/sa-rep.$$
exit $fail
