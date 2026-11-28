# Data Model: Analizador Local de Seguridad para Servidores

**Feature**: `001-server-security-scanner` | **Fecha**: 2026-11-19

Este documento define las entidades lógicas del análisis. La forma serializada exacta está en
[contracts/report.schema.json](./contracts/report.schema.json) y en
[contracts/live-events.schema.json](./contracts/live-events.schema.json). Los nombres de los
campos van en inglés, en `snake_case`, porque son el contrato de la máquina; los textos de cara
al usuario van en español.

---

## Diagrama de relaciones

```text
Host 1───* Scan 1───* Finding *───1 Rule
                │        │
                │        └──* RemediationStep
                ├───* DomainResult
                ├───* SoftwareComponent *───* VulnerabilityRecord (en VulnDB)
                └───1 ActionPlan (vista ordenada de Finding)

VulnDB (manifest) ──referenciada por──> Scan.vulndb
FleetView ──agrega──> * Scan (de * Host)
```

---

## Host

Representa el equipo analizado. Se identifica de forma estable entre ejecuciones.

| Campo | Tipo | Reglas |
|-------|------|--------|
| `host_id` | string (hex, 64) | `sha256("server-analytic:" + id de máquina)`. Obligatorio y estable. Nunca contiene el id crudo |
| `hostname` | string | Obligatorio |
| `os_family` | enum `linux` \| `windows` \| `darwin` | Obligatorio |
| `os_name` | string | Por ejemplo "Ubuntu", "Windows Server", "macOS" |
| `os_version` | string | Por ejemplo "22.04", "2019 (17763.6414)", "14.6" |
| `distro_family` | enum `debian` \| `rhel` \| `suse` \| `alpine` \| `arch` \| `amazon` \| `oracle` \| `generic` \| `null` | `generic` indica el modo genérico (FR-005a). `null` fuera de Linux |
| `distro_id` | string | El `ID` de `/etc/os-release`, cuando existe |
| `kernel_version` | string | |
| `arch` | enum `amd64` \| `arm64` \| `386` \| `arm` | |
| `environment` | enum `physical` \| `vm` \| `container` \| `wsl` \| `crostini` \| `unknown` | Edge case de contenedores y VMs |
| `eol` | objeto `{ is_eol: bool, eol_date: date?, source: string }` | Si `is_eol` es verdadero, se genera un Finding Crítico (FR-016) |

---

## Scan

Representa una ejecución de la herramienta en un Host.

| Campo | Tipo | Reglas |
|-------|------|--------|
| `scan_id` | string (UUIDv7) | Único y ordenable por tiempo |
| `schema_version` | semver string | `1.0.0` en esta versión |
| `tool` | `{ name, version, flavor: main\|legacy, commit }` | |
| `started_at` / `finished_at` | RFC 3339 UTC | `finished_at` es nulo si se interrumpe |
| `duration_ms` | int | |
| `status` | enum `running` \| `complete` \| `partial` \| `interrupted` | Ver la máquina de estados |
| `privilege` | enum `admin` \| `limited` | |
| `skipped_for_privilege` | lista de `{ domain, check, reason }` | Obligatoria si `privilege` es `limited` (FR-006) |
| `options` | `{ domains_enabled[], full_disk: bool, live_min_severity, cpus }` | |
| `vulndb` | `{ version, generated_at, age_days, stale: bool, sources[] }` o `null` | `stale` es verdadero si `age_days` > 7 (FR-031). Es `null` si falta la base, y entonces hay un warning |
| `domains` | lista de DomainResult | |
| `findings` | lista de Finding | |
| `summary` | `{ by_severity: {critical,high,medium,low,info}, by_domain: {...}, max_severity, exit_code }` | |
| `diff` | `{ previous_scan_id, new, pending, resolved }` o `null` | FR-022 |
| `warnings` | lista de `{ code, message, domain? }` | Fallos no fatales |

### Máquina de estados de Scan

```text
running ──(todos los dominios terminan)───────────────> complete
running ──(algún dominio timeout/error/no soportado)──> partial
running ──(SIGINT/SIGTERM/apagado)────────────────────> interrupted
```

- Al recibir `interrupted`, el writer NDJSON ya tiene en disco todos los hallazgos emitidos, y se
  intenta escribir un `report.json` con `status: interrupted` (edge case de interrupción).
- Un dominio `not_applicable`, por ejemplo una verificación solo de Windows en Linux, **no**
  convierte el Scan en `partial`.

---

## DomainResult

Representa el resultado de una de las nueve áreas de análisis (FR-008 a FR-016), más el escaneo
de malware.

| Campo | Tipo | Reglas |
|-------|------|--------|
| `domain` | enum `os_packages` \| `app_dependencies` \| `network_ports` \| `processes` \| `malware` \| `persistence` \| `accounts` \| `hardening` \| `filesystem` \| `patch_level` | `malware` es el subdominio de procesos y archivos de FR-011a, separado para medir progreso y tiempo |
| `status` | enum `pending` \| `running` \| `done` \| `partial` \| `failed` \| `skipped` \| `not_applicable` | `skipped` cuando el operador lo desactivó (FR-017) |
| `started_at` / `finished_at` | RFC 3339 | |
| `findings_count` | int | |
| `items_inspected` | int | Paquetes, puertos, archivos, etc. Se usa en la barra de progreso |
| `reason` | string? | Obligatorio si el estado es `partial`, `failed`, `skipped` o `not_applicable` |
| `limited_by` | lista de enum `privilege` \| `timeout` \| `os_unsupported` \| `generic_mode` \| `no_vulndb` | |

**Transiciones**: `pending → running → (done | partial | failed)`. Los estados `skipped` y
`not_applicable` se asignan antes de ejecutar.

---

## Finding

Representa un problema detectado. Es la unidad central del reporte, de la salida en vivo y del
modo guiado.

| Campo | Tipo | Reglas |
|-------|------|--------|
| `fingerprint` | string (hex, 64) | `sha256(rule_id \| host_id \| evidence_key)`. Estable entre análisis (R8) |
| `rule_id` | string | Patrón `SA-<CAT>-<SUB>-<NNN>`, por ejemplo `SA-VULN-OS-001` o `SA-HARD-LNX-014` |
| `domain` | enum (igual que DomainResult) | |
| `category` | string | Subcategoría legible, por ejemplo "Servicio expuesto" |
| `title` | string (es) | Obligatorio, de 120 caracteres como máximo |
| `severity` | enum `critical` \| `high` \| `medium` \| `low` \| `info` | Obligatorio |
| `cvss` | `{ version, score, vector }` o `null` | FR-019 |
| `known_exploited` | bool | Viene de KEV |
| `epss` | float [0,1] o `null` | |
| `exposure` | enum `network_exposed` \| `local_only` \| `none` \| `unknown` | Entra en el cálculo de la prioridad |
| `priority_score` | int [0,100] | Fórmula de R8 |
| `priority_band` | enum `P1` \| `P2` \| `P3` \| `P4` | |
| `evidence` | objeto tipado por dominio (ver abajo) | Obligatorio. Los secretos van redactados |
| `evidence_key` | string | Lo que entra en el fingerprint |
| `risk` | string (es) | Explicación en lenguaje claro. Obligatoria |
| `remediation` | `{ steps: RemediationStep[], generic: bool, os_family, distro_family }` | Obligatoria si la severidad es Media o superior (SC-005) |
| `verification` | `{ description, command? }` | Obligatoria si la severidad es Media o superior |
| `references` | lista de `{ type: cve\|ghsa\|cis\|vendor\|mitre\|other, id?, url? }` | |
| `vuln_ids` | lista de string | CVE, GHSA, DSA, RHSA, etc. Solo para los dominios de vulnerabilidades |
| `detected_at` | RFC 3339 | Momento en que se emitió en vivo |
| `diff_status` | enum `new` \| `pending` \| `resolved` o `null` | Se completa en el diff |

### Evidencia por dominio

| Dominio | Campos de `evidence` |
|---------|------------------------|
| `os_packages` / `app_dependencies` | `component: { name, version, ecosystem, purl, location }`, `fixed_version?`, `vuln_id` |
| `network_ports` | `protocol`, `address`, `port`, `pid`, `process_name`, `exe_path`, `user`, `firewall_allows?` |
| `processes` | `pid`, `ppid`, `exe_path`, `cmdline` (truncada a 512 caracteres y con argumentos sensibles redactados), `user`, `sha256`, `reasons[]` (`unpackaged`, `temp_path`, `deleted_binary`, `masquerade`, `ioc_match`, `suspicious_network`) |
| `malware` | `path`, `sha256`, `size`, `match: { engine: hash\|yara\|heuristic, rule, source }` |
| `persistence` | `mechanism` (`systemd`, `cron`, `run_key`, `scheduled_task`, `launchd`, `kmod`, …), `location`, `target`, `owner_package?` |
| `accounts` | `account`, `issue` (`uid0`, `empty_password`, `nopasswd_sudo`, `weak_key`, `guest_enabled`, …), `source` |
| `hardening` | `control_ref` (CIS id), `check_type`, `target`, `expected`, `actual` |
| `filesystem` | `path`, `mode`, `owner`, `issue` (`suid_unusual`, `world_writable`, `secret_exposed`); si es un secreto, `secret: { type, line, prefix (4), length }` y **nunca** el valor |
| `patch_level` | `os_version`, `kernel`, `eol_date?`, `reboot_required`, `missing_updates?` |

### Validaciones

- Si la severidad es Media o superior, `remediation.steps` debe tener al menos un paso y
  `verification` es obligatorio.
- `evidence` nunca contiene valores de secretos. El test de redacción busca patrones de los
  fixtures y falla si los encuentra.
- `fingerprint` es único dentro de un Scan. Si dos detectores generan el mismo fingerprint, se
  fusionan sus referencias y se conserva la severidad más alta.

---

## RemediationStep

| Campo | Tipo | Reglas |
|-------|------|--------|
| `order` | int ≥ 1 | Consecutivo |
| `description` | string (es) | Obligatorio |
| `command` | string? | Un comando listo para copiar, con el paquete o la versión ya sustituidos. La herramienta **nunca** lo ejecuta |
| `requires_admin` | bool | |
| `requires_reboot` | bool | |
| `notes` | string? | Advertencias, por ejemplo "programe una ventana de mantenimiento" |

---

## ActionPlan

Es una vista derivada, que no se persiste por separado. Se calcula a partir de `Scan.findings`.

- Orden: `priority_band` ascendente (P1 primero), luego `priority_score` descendente, luego
  `severity` y luego `domain`.
- Agrupación opcional por componente: por ejemplo, cinco CVE del mismo paquete se presentan como
  una sola acción ("actualizar openssl") que referencia los cinco fingerprints. Así se reduce el
  ruido en el modo guiado.
- Estado de revisión del modo guiado: `<data-dir>/guide-state.json` guarda
  `{ fingerprint: reviewed_at }`. Es solo una ayuda del operador y no cambia los hallazgos.

---

## SoftwareComponent

| Campo | Tipo | Reglas |
|-------|------|--------|
| `name` | string | |
| `version` | string | |
| `ecosystem` | string | Nombre de ecosistema OSV, por ejemplo `Debian:12`, `Alpine:v3.20`, `npm`, `PyPI`, `Go` |
| `purl` | string | Package URL |
| `source` | enum `os` \| `app` | |
| `locations` | lista de rutas | Lockfile, binario o base de datos del gestor |
| `owner_package` | string? | Para binarios sueltos |
| `vuln_ids` | lista de string | Se llena con el matching |

Se serializa en `sbom.cdx.json`. El `report.json` solo incluye los componentes que tienen
vulnerabilidades, para que el reporte no crezca demasiado.

---

## VulnDB (manifest del paquete `.sadb`)

| Campo | Tipo | Reglas |
|-------|------|--------|
| `format_version` | int | La herramienta acepta un rango soportado. Fuera de ese rango, rechaza el paquete |
| `db_version` | string | `YYYYMMDD.N` |
| `generated_at` | RFC 3339 | Base del cálculo de antigüedad |
| `sources` | lista de `{ name, url, fetched_at, records, sha256, license }` | |
| `files` | lista de `{ path, sha256, size }` | Se verifican al importar |
| `malware` | `{ hash_count, yara_rules_loaded, yara_rules_dropped, sources[] }` | |
| `min_tool_version` | semver | |

La firma va en `manifest.json.minisig`. Se verifica contra la llave pública compilada en el
binario.

**Ciclo de vida**: `importing → verified → active`. Un fallo en la verificación lleva a
`rejected`. La base `active` anterior se conserva en `<data-dir>/vulndb/previous/` hasta que la
nueva se activa con éxito, y entonces se reemplaza de forma atómica.

---

## FleetView

| Campo | Tipo | Reglas |
|-------|------|--------|
| `generated_at` | RFC 3339 | |
| `inputs` | `{ processed: int, rejected: [{ file, reason }] }` | FR-028 |
| `hosts` | lista de `{ host_id, hostname, os, last_scan_at, risk_score, open_by_severity, rounds: int, trend: {new, pending, resolved} }` | Ordenada por `risk_score` descendente |
| `top_vulns` | lista de `{ vuln_id, severity, known_exploited, hosts_affected, host_ids[] }` | Ordenada por `hosts_affected` |
| `os_distribution` | mapa `os_name+version → count` | |
| `rounds` | lista de `{ round_label, scans: int, totals_by_severity }` | Una ronda es el conjunto de reportes de una misma subcarpeta o ventana de fechas |

`risk_score` de un host = Σ `priority_score` de sus hallazgos abiertos de la última ronda, más 50
por cada hallazgo P1.
