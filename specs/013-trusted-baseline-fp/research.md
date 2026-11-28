# Research: Reducción de falsos positivos y ruido

Todas las decisiones preservan: offline, sin IA en el análisis, determinista, esquema aditivo.

## R1 — Baseline de confianza + verificación de firma (FR-001/003)

- **Decisión**: reusar `internal/inspect.SystemSignature(ctx, path)` (ya existe; WinVerifyTrust en Windows, offline, aislado con build tags `signature_windows.go`/`signature_other.go`) para verificar Authenticode durante el análisis de malware. Complementar con un **baseline embebido/versionado** de componentes conocidos-buenos (publisher esperado + rutas canónicas + hashes), cargado por un nuevo paquete `internal/trustbaseline`.
- **Supresión (Q1)**: si el componente coincide con el baseline **y** su firma es válida del publisher esperado **y** está en ruta canónica → se **suprime por completo** el hallazgo de malware, registrando la evidencia. Firma inválida / ruta anómala / hash desconocido → NO se suprime (FR-010).
- **Rationale**: la infraestructura de firma ya existe y es offline; combinarla con rutas canónicas hace la suplantación extremadamente difícil.
- **Alternativas**: solo-nombre (rechazada: trivial de suplantar); solo-hash (rechazada: requiere catálogo completo; se usa como complemento).

## R2 — Consolidación de hallazgos (FR-014)

- **Decisión**: una pasada de consolidación en `internal/report/aggregate.go` que agrupa hallazgos que comparten (identificador de vulnerabilidad + paquete + versión) en **un** hallazgo con la lista de ubicaciones afectadas como evidencia. Caso especial: `stdlib`/toolchain de Go se consolida por versión de Go.
- **Rationale**: los reportes reales muestran `stdlib` ×2447, `Xml` ×265: el operador corrige una vez; verlo una vez es correcto y no pierde información (las ubicaciones quedan como evidencia).
- **Alternativas**: dedup por host con sub-filas (menos agresivo, aún pesado); dejar por ubicación (status quo, inusable).

## R3 — Exclusión de directorios de dev/herramientas/propios (FR-015)

- **Decisión**: extender el mecanismo de `internal/detectors/malware/scope.go` (y el walk de filesystem/appdeps) con una **lista de exclusión determinista y versionada**: almacenes de historial/snapshots (`~/.claude/file-history`, equivalentes de editores), VCS (`.git`), cachés (`~/.cache`, `node_modules/.cache`), SDKs (`Android/Sdk`, toolchains) y los archivos propios de la herramienta. La lista se hornea en el build y el reporte puede indicar qué se excluyó.
- **Rationale**: los 59 "malware" reales venían 100% de `~/.claude/file-history` (snapshots de código con texto de "reverse shell"); son artefactos de desarrollo, no binarios desplegados.
- **Alternativas**: solo degradar a info (más ruido); excluir solo snapshots (deja el ruido de testdata/SDK).
- **No-regresión**: la exclusión NO aplica a binarios desplegados fuera de esos directorios (SC-008).

## R4 — Incremental por defecto (FR-016)

- **Decisión**: invertir el default de `--update` en `internal/cli/scan.go` a **incremental activado**, con un flag explícito `--fresh` (o `--no-update`) para forzar un análisis desde cero. `scripts/analyze.sh` (menú opción 2) hereda el default. Reusa `report.Reconcile` (spec 009) sin cambios de lógica.
- **Rationale**: los dos reportes traían `status` vacío porque se corrió sin `--update`; por eso "lo resuelto reaparece". El reconciliador ya existe; solo falta que sea el camino por defecto.
- **Alternativas**: pasar `--update` desde `analyze.sh`/menú (más frágil, no cubre `make scan`); dejar opt-in (no resuelve la queja).
- **Compatibilidad**: el proyecto anterior nunca se corrompe (spec 009 FR-009); `--fresh` conserva el comportamiento viejo.

## R5 — Auto-exclusión del propio binario/dependencias (FR-017)

- **Decisión**: el escáner identifica su propia identidad (ruta de su ejecutable vía `os.Executable`, su ruta de módulo `server-analytic`, y los archivos empaquetados que distribuye) y **excluye** esos componentes de los hallazgos (dependencias y malware). Se implementa como regla determinista en los detectores de dependencias/filesystem.
- **Rationale**: 1361 hallazgos reales apuntaban a `server-analytic` (su `testdata`, sus deps). La herramienta no debe detectarse a sí misma.
- **Alternativas**: no excluir (sigue el auto-ruido); excluir por nombre suelto (riesgo de ocultar un binario homónimo ajeno — se evita atando a la identidad del propio ejecutable/módulo).

## R6 — Build al día, sin alertas de vulnerabilidades (FR-018)

- **Decisión**: mantener Go y las dependencias actualizados como parte del flujo de build; la etapa de validación ligera ya corre `govulncheck` (vuln-check) y debe quedar sin alertas en condiciones normales. Añadir un objetivo/paso de mantenimiento (p. ej. `make deps-update` documentado) y mantener `go.mod`/toolchain al día. Una vulnerabilidad real de la herramienta SÍ se muestra para corregir (no se silencia).
- **Rationale**: el usuario pidió que el build no genere alertas; la forma correcta no es silenciar govulncheck sino mantener el árbol limpio (ya se hizo con `x/crypto` → 0.58.x y Go 1.27.4).
- **Alternativas**: silenciar govulncheck (rechazada: oculta vulnerabilidades reales, viola el propósito de la herramienta).

## R7 — Curación del baseline en el build, con IA opcional (FR-008/009)

- **Decisión**: nuevo `dbbuilder/trustcurate` que, en el build (con internet), propone candidatos al baseline (opcionalmente con IA) y **verifica cada uno de forma determinista** (firma válida del publisher / hash en catálogo autoritativo conocido-bueno) antes de incluirlo. Salida: baseline **versionado y reproducible** (mismos insumos → mismo baseline). La IA nunca es la única base.
- **Rationale**: respeta la constitución ("la IA aconseja, no actúa") y el patrón de enriquecimiento del `.sadb`.
- **Alternativas**: IA autora con revisión humana (más riesgo); sin IA (más conservador, menor cobertura) — se deja IA como ayuda opcional verificada.
