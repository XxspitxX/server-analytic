# Contract: CLI `server-analytic`

**Versión del contrato**: 1.0.0. Todos los mensajes de cara al usuario están en español
(FR-035). Cada subcomando acepta `--help`.

## Flags globales

| Flag | Por defecto | Descripción |
|------|-------------|-------------|
| `--output-dir <ruta>` | `./server-analytic-out` | Única ruta donde se escriben reportes (Principio III) |
| `--data-dir <ruta>` | la carpeta del ejecutable, o `/var/lib/server-analytic`, `%ProgramData%\server-analytic` o `/Library/Application Support/server-analytic` si es escribible | Ubicación de la base de vulnerabilidades, el historial y el estado del modo guiado |
| `--plain` | automático si no hay TTY | Fuerza la salida de texto simple, sin TUI |
| `--no-color` | `false` | Desactiva los colores ANSI. También se respeta la variable `NO_COLOR` |
| `-q, --quiet` | `false` | Solo muestra el resumen final |
| `--version` | | Muestra la versión de la herramienta, el flavor, el commit y la versión de la base cargada |

## Subcomandos

### `scan`: ejecutar el análisis (US1, FR-001 a FR-020, FR-018a a FR-018d)

```text
server-analytic scan [flags]
```

| Flag | Por defecto | Descripción |
|------|-------------|-------------|
| `--domains <lista>` | `all` | Lista separada por comas de: `os_packages,app_dependencies,network_ports,processes,malware,persistence,accounts,hardening,filesystem,patch_level` |
| `--skip <lista>` | vacío | Dominios a excluir (FR-017) |
| `--live-min-severity <nivel>` | `medium` | Nivel mínimo que se lista en vivo: `info`, `low`, `medium`, `high` o `critical` |
| `--live-format <fmt>` | `auto` | `auto` (TUI o texto), `text` o `ndjson` (eventos por stdout) |
| `--full-disk` | `false` | Escaneo de malware en todo el disco local. Pide confirmación |
| `--yes` | `false` | Acepta las confirmaciones (para uso no interactivo) |
| `--cpus <n>` | `1` | Núcleos máximos |
| `--timeout <dur>` | `3m` por dominio, `6m` para malware | Tiempo máximo por dominio |
| `--require-db` | `false` | Aborta con código 13 si no hay una base de vulnerabilidades válida |
| `--formats <lista>` | `json,html,md,sbom` | Reportes a generar |
| `--no-diff` | `false` | No compara con el análisis anterior |

**Salida en disco** (`<output-dir>/<hostname>-<timestamp>/`):

| Archivo | Contenido |
|---------|-----------|
| `findings.ndjson` | Stream de eventos, que se escribe en vivo ([live-events.schema.json](./live-events.schema.json)) |
| `report.json` | Reporte completo ([report.schema.json](./report.schema.json)) |
| `report.html`, `report.md` | Reportes legibles para personas |
| `sbom.cdx.json` | SBOM en CycloneDX 1.6 |

Todos los archivos se crean con permisos `0600` o con la ACL equivalente.

**Ejemplo de salida en vivo** (TTY):

```text
[CRÍTICA] parches     Sistema fuera de soporte: CentOS Linux 7 (EOL 2024-06-30)
[ALTA]    puertos     Servicio expuesto: redis-server en 0.0.0.0:6379 (pid 812, usuario redis)
[ALTA]    paquetes    openssl 3.0.2-0ubuntu1.10 → CVE-2024-XXXX (KEV) · corregido en 3.0.2-0ubuntu1.15
──────────────────────────────────────────────────────────────────────────────
✓ parches  ✓ cuentas  ⟳ paquetes 812/1430  ⟳ puertos  · malware  · hardening …
Críticas 1 · Altas 2 · Medias 5 · Bajas 14 · Info 31            ⏱ 00:01:42
```

**Salida simple** (sin TTY o con `--plain`): una línea por evento visible y una línea de
progreso cada 5 s, por ejemplo `progreso: 4/10 áreas, 22 hallazgos, 00:01:42`.

**Códigos de salida**:

| Código | Significado |
|--------|-------------|
| 0 | Sin hallazgos, o solo Info |
| 1 | Severidad máxima Baja |
| 2 | Severidad máxima Media |
| 3 | Severidad máxima Alta |
| 4 | Severidad máxima Crítica |
| 10 | Error de uso |
| 11 | Error de ejecución |
| 12 | Otro análisis en curso |
| 13 | Base de vulnerabilidades inválida o ausente (solo con `--require-db`) |

### `guide`: modo guiado de remediación (US2, FR-021)

```text
server-analytic guide [--report <ruta report.json>] [--min-severity medium]
```

Por defecto abre el último reporte del `output-dir`. Las teclas son:

- `→` / `n`: hallazgo siguiente;
- `←` / `p`: hallazgo anterior;
- `r`: marcar como revisado;
- `c`: copiar el comando del paso;
- `f`: filtrar;
- `q`: salir.

Sin TTY, imprime el plan de acción completo como texto numerado. **Nunca ejecuta comandos.**

### `diff`: comparar dos análisis (US2, FR-022)

```text
server-analytic diff [<report-anterior.json> <report-nuevo.json>]
```

Sin argumentos, compara los dos análisis más recientes del historial. Muestra los hallazgos
`resueltos`, `pendientes` y `nuevos`, y acepta `--format text|json`.

### `report`: regenerar reportes (US1)

```text
server-analytic report --input <report.json> --formats html,md
```

Regenera los formatos legibles a partir de un `report.json` existente, sin volver a analizar.

### `fleet`: consolidar la flota (US4, FR-027, FR-028)

```text
server-analytic fleet <carpeta> [--output <carpeta-salida>] [--rounds-by subdir|date]
```

Lee recursivamente todos los `report.json`. Genera `fleet.json` y `fleet.html`, e imprime un
resumen con el número de reportes procesados, el de rechazados (con sus motivos) y el top 10 de
hosts por riesgo. Sale con código 0 aunque haya reportes rechazados, y con 11 si no pudo
procesar ninguno.

### `db`: base de vulnerabilidades (US5, FR-029 a FR-031)

```text
server-analytic db status
server-analytic db import <archivo.sadb>
server-analytic db verify <archivo.sadb>
```

- `status`: muestra la versión, la fecha, la antigüedad, las fuentes, el número de registros y
  las firmas de malware.
- `import`: verifica la firma y los hashes, la versión de formato y `min_tool_version`, y luego
  activa la base de forma atómica. Si algo falla, la base anterior sigue activa y sale con
  código 13.
- `verify`: verifica sin importar.

### `doctor`: diagnóstico del entorno

```text
server-analytic doctor
```

Muestra:

- el SO, la distribución y la familia detectados, y si se usa el modo genérico;
- la arquitectura y el entorno (VM, contenedor, Crostini);
- el nivel de privilegios y los dominios que se verán limitados;
- el estado de la base de vulnerabilidades;
- si la ruta de salida es escribible y su espacio libre;
- si el sistema está por debajo de los mínimos del flavor main, con la recomendación de usar el
  binario legacy.

---

# Contract: CLI `server-analytic-db` (estación de construcción, NO se despliega en servidores)

```text
server-analytic-db build --out <archivo.sadb> --key <minisign.key> [--sources all|<lista>] [--cache-dir <ruta>]
server-analytic-db keygen --out <prefijo>
server-analytic-db inspect <archivo.sadb>
```

- `build`: descarga las fuentes ([research.md R3](../research.md) y R6), normaliza los datos,
  construye el índice, compila y filtra las reglas YARA, genera el manifest y lo firma. Al final
  imprime los registros por fuente y las reglas YARA cargadas y descartadas.
- `keygen`: genera el par de llaves minisign. La llave pública se incrusta en el escáner al
  compilarlo (`make build`, con la variable `SA_DB_PUBKEY`).
- Es el **único** binario del proyecto que usa la red.

---

# Contract: CLI `server-analytic-legacy`

Es el mismo contrato que `server-analytic`, restringido a los subcomandos `scan` (sin `--full-disk`
ni la TUI), `db status`, `db import`, `report --formats md` y `doctor`. Su `report.json` cumple el
mismo [report.schema.json](./report.schema.json), con `tool.flavor = "legacy"`. Los dominios que
no implementa aparecen con `status: not_applicable` y `limited_by: ["os_unsupported"]`.
