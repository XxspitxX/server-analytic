# Validación: barra de progreso y plan de soluciones

**Fecha**: 2026-11-20 · **Estación**: Ubuntu 26.04 amd64, Go 1.27.4, Go 1.20.14, Docker 29.7.2 ·
**Constitución**: v2.0.0

## Escenarios de quickstart.md

| § | Escenario | Resultado | Evidencia |
|---|-----------|-----------|-----------|
| 1 | Barra de progreso | ✅ PASA | Análisis real (NDJSON): `percent` desde el segundo 1, `eta_ms` desde los 3 s, monótono, 100 % solo al final. TUI: `[███░░] 63%  00:02:14 transcurrido · ~1m20s restantes · Malware`, que se reduce a `63% · ~1m20s` con menos de 40 columnas. Modo texto: `progreso: 63% · 6/10 áreas · … · ~1m20s restantes`, sin caracteres de barra. Pruebas: `internal/engine/progress` (8 casos), `internal/ui/live` |
| 1b | Precisión del ETA (SC-002) | ⚠️ PARCIAL | El estimador aprende los pesos del análisis anterior del host (probado con eventos sintéticos). No se midió el error sobre dos análisis completos largos de la estación |
| 2 | Progreso de la opción 1 | ✅ PASA | En terminal: `[2/6] Database ..... running 1s … 2s` y luego `OK (3s)`. Sin terminal no cambia nada (`tests/package` pasa) |
| 3 | Agrupación (SC-003, SC-004) | ✅ PASA | `TestFixPlanGrouping` en Debian 12: 100 EICAR registrados en la lista dpkg de `bash` más su vulnerabilidad → **1** solución (101 hallazgos). 118 hallazgos → 17 soluciones. Estación real: 799 → 70 (análisis parcial), 8 439 → 841 (reporte completo anterior) |
| 4 | Vista `fix` y marcas | ✅ PASA | `internal/ui/fixui` (9 pruebas): lista, detalle, `e` despliega, `d`/`s` persisten, `c` copia, `f` filtra, aviso de análisis incompleto, "marked done but still detected". Menú: `3) Fix problems on this machine` (`tests/make`, 27 comprobaciones) |
| 5 | Botón Fix del HTML | ✅ PASA | `internal/report/fixplan_html_test.go`: sección "Plan de soluciones", `data-fix-command`, botón en cada hallazgo cubierto, sin `fetch`/`XMLHttpRequest`/`<form>`/URLs locales, CSP `default-src 'none'` (nueva) |
| 6 | Apply con salvaguardas (SC-007) | ✅ PASA (8 familias Linux) | `TestApply` con terminal simulada por `script`, en Debian 12, Rocky 9, Fedora 40, Oracle 8, Amazon 2023, openSUSE Leap 15, Alpine 3.20 y Arch. Ver detalle abajo |
| 6b | Apply en macOS / Windows | ⏸ NO EJECUTADO | Job `apply` en `.github/workflows/ci.yml` y `tests/applyci` (compila para darwin y windows). No se puede correr desde esta estación: `darwin` y `windows` siguen como **solo guía** (constitución VII) |
| 7 | Análisis de solo lectura (SC-008) | ✅ PASA | `TestScanIsReadOnly`: `find / -xdev -newer /marker` vacío tras un análisis completo. `TestScanDoesNotImportApply`: solo `internal/cli/fix_apply.go` importa `internal/apply` y ningún paquete del análisis depende de él. `TestApplyHasNoNetworkCode` |
| 8 | Recapitulación (US4) | ✅ PASA | Dos análisis reales seguidos: `Previous scan: 0 fixes resolved (0 findings) · 0 new`. `fixplan.Diff` (resueltas/pendientes/nuevas). El re-análisis de Apply no entra al historial |
| 9 | Legacy | ✅ PASA | `report.md` legacy con "Plan de soluciones" (solo guía, `see steps`). `make validate-legacy` pasa: staticcheck, gosec y triage con las trazas firmadas sin cambios |

### Detalle de `TestApply` (por familia)

| Caso | Esperado | Resultado |
|------|----------|-----------|
| `fix FIX-…` sin terminal | Solo lista; no aplica | EICAR sigue presente |
| ID mal escrito | `cancelled`, nada ejecutado | EICAR sigue presente; registrado `cancelled` |
| Cuarentena confirmada | Movido a `<data-dir>/quarantine/<sha256>.bin` (0400) | `Resolved 1 of 1 findings`; registrado `applied` |
| Upgrade confirmado | Gestor real con argv absoluto, código 0, re-análisis | `apt-get install -y --only-upgrade bash`, `dnf -y upgrade bash`, `zypper --non-interactive update bash`, `apk upgrade busybox`, `pacman -Sy --noconfirm bash`. La verificación informa correctamente "no pasó": la base de prueba exige la versión inalcanzable 999:999 |
| Archivo `/etc/server-analytic/no-apply` | Apply bloqueado | `disabled on this machine by policy`; sin nuevo intento aplicado |

## Calidad

- `go test ./...`: pasa (incluye `internal/apply`: 14 pruebas de salvaguardas e inyección).
- `make lint LINT_STRICT=1`: vet, outfscheck, staticcheck y golangci-lint con **0 issues**.
  Excepciones nuevas justificadas:
  - outfscheck permite `internal/apply` y bloquea nombres parecidos (`internal/applyx`, con
    prueba);
  - `#nosec G204` en el ejecutor de Apply (argv de acciones embebidas);
  - `#nosec G703` en rutas del operador y en la búsqueda de winget.
- `pkg/reportschema/fixplan` compila y pasa sus pruebas con Go 1.20.14.

## Correcciones durante la implementación

- **`--help` entraba en pánico** (error previo a esta funcionalidad): la plantilla de ayuda
  insertaba un texto traducido con comillas. Se escapa con `strconv.Quote` y hay una prueba
  nueva (`TestHelpRenders`).
- **El plan se calculaba después de guardar el historial**, así que la recapitulación nunca
  tenía con qué comparar. Ahora el plan se calcula antes de `applyDiff`.
- **Paquetes sin corrección publicada**: en la estación eran 691 soluciones sin acción posible.
  Se agrupan en una solución informativa ("Vigilar N paquetes…") que va al final.
- **Entrada pegada en la vista `fix`**: varias teclas juntas se procesan de a una.
- **Pruebas con `script`**: Bubble Tea consulta el color de fondo en su `init()` y espera la
  respuesta hasta 5 s. La prueba escribe después de esa ventana; en terminales reales no se
  nota.

## Paquete de distribución (`make package`, T051)

- `make package`: las 6 etapas en `OK` en 710 s. La validación completa tardó 11 min 24 s e
  incluyó las pruebas de integración de las 8 familias de Apply. Resultado:
  `dist/server-analytic-dev.zip` (124 MB), 15 SBOM y `SHA256SUMS` firmado.
- **Zip en Debian 12 sin red**:
  - `sha256sum -c` sin errores;
  - `./run.sh` genera `report.html` con "Plan de soluciones" y 45 botones Fix que copian
    `sudo ./run.sh fix FIX-…`;
  - `./run.sh fix --list` funciona sin terminal: la cuarentena aparece como `[apply]` y
    "Vigilar 42 paquetes" al final, como informativa.
