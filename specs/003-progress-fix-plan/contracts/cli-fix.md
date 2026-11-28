# Contract: `server-analytic fix`, menú y scripts del paquete

## Subcomando `fix`

```text
server-analytic fix [FIX-ID] [--list] [--no-apply] [--output-dir DIR] [--data-dir DIR]
```

| Forma | Efecto |
|-------|--------|
| `fix` | Vista interactiva con las soluciones del último análisis (`report.json` más reciente en `--output-dir`) |
| `fix FIX-3A9C1E` | Abre directamente el detalle de esa solución. Si el ID no existe en el último análisis: `FIX-3A9C1E is not in the latest scan (it may be resolved). Run a new scan or open the list with: fix` y código 10 |
| `fix --list` | Imprime el plan en texto plano (también sin terminal); nunca aplica nada |
| `--no-apply` | Deshabilita Apply en esta sesión. También lo deshabilitan `SA_NO_APPLY=1`, un archivo `no-apply` junto al binario y el archivo de política del servidor `/etc/server-analytic/no-apply` (Unix) o `%ProgramData%\server-analytic\no-apply` (Windows) |

Sin análisis previo: `No scan found. Run a scan first (make analyze / ./run.sh).` y código 10.

### Vista de lista (navegación en inglés, contenido en español)

```text
Fix plan — 12 fixes cover 187 findings  (3 critical · 22 high · 40 medium)
Previous scan: 4 fixes resolved (61 findings) · 1 new

 ▸ FIX-3A9C1E  CRIT  Actualizar openssl a 3.0.15                 41 findings   [apply]
   FIX-77B021  HIGH  Reinstalar libfoo (100 alertas de malware)   100 findings [apply]
   FIX-0C4D2E  HIGH  Cerrar el puerto 3306/tcp hacia afuera         2 findings  guide only
   FIX-91AA03  MED   … marked done but still detected

↑/↓ move · enter details · a apply · d done · s skip · c copy commands · f filter · q quit
```

### Vista de detalle

```text
FIX-3A9C1E · Actualizar openssl a 3.0.15 · resolves 41 findings (3 critical, 30 high, 8 medium)
Riesgo: …
Pasos (debian):
  1. sudo apt-get update
  2. sudo apt-get install -y --only-upgrade openssl
Verificación: dpkg-query -W openssl  (>= 3.0.15)
Requires admin · may require service restart
Covered findings (41) ▸ enter to expand
```

### Apply (constitución III, salvaguardas 1-10)

```text
Apply FIX-3A9C1E — the following commands will run on this machine:
  /usr/bin/apt-get update
  /usr/bin/apt-get install -y --only-upgrade openssl
Type FIX-3A9C1E to confirm (anything else cancels): _
```

- Sin terminal interactiva: `Apply needs an interactive terminal.` → `refused`.
- Solución que requiere administrador, sin privilegios: `Apply needs administrator rights: run with sudo / as Administrator` → `refused`, antes de la vista previa.
- Análisis incompleto: la lista y `--list` muestran arriba `Scan incomplete (<status>): this plan may be partial.`
- Apply deshabilitado: la tecla `a` muestra `Apply is disabled on this machine (--no-apply / policy). Use the steps above.`
- Solución no aplicable: `Guide only: <guide_only_reason>`.
- Durante la ejecución, la salida del gestor de paquetes se ve en vivo. Ante el primer error:
  `Step 2 failed (exit 100). Stopped; nothing else was run.` → `failed`.
- Al terminar:

  ```text
  Verification: passed (openssl 3.0.15 installed)
  Re-scanning os_packages…  done
  Resolved 41 of 41 findings. Logged to <data-dir>/fixes/actions.ndjson
  ```

Códigos de salida de `fix FIX-ID` cuando se usa Apply:

| Código | Significado |
|--------|-------------|
| 0 | `applied` con todos los hallazgos resueltos, o salida sin aplicar |
| 1 | `applied` con hallazgos que siguen presentes |
| 2 | `failed` |
| 3 | `cancelled` |
| 10 | Uso inválido, sin análisis previo o sin terminal |

## Menú `make` (extiende `specs/002-simplified-menu/contracts/menu-and-targets.md`)

```text
server-analytic

  1) Build package for servers
  2) Scan this machine
  3) Fix problems on this machine
  0) Exit
```

- Opción inválida: `Invalid option '<x>'. Choose 1, 2, 3 or 0.`
- `3` → `make fix` → `scripts/fix.sh`, que compila si hace falta y ejecuta
  `bin/server-analytic fix --output-dir server-analytic-out`. Si no hay análisis, sugiere la
  opción 2.
- `make fix` se agrega a `make help` como `## Open the fix plan for this machine (apply fixes one at a time)`.

## Opción 1 del menú: progreso por etapa (FR-005)

Con terminal, la línea de la etapa en curso se reescribe cada segundo:

```text
[3/6] Validate ..... running 1m12s
```

Al terminar se sustituye por la línea final (`OK (1m26s)`, etc.). Sin terminal no hay
indicador.

## `run.sh` / `run.bat`

| Uso | Efecto |
|-----|--------|
| `sudo ./run.sh` | Igual que antes. Al terminar, si hay terminal: `Open the fix plan now? [y/N]` |
| `sudo ./run.sh fix [FIX-ID]` | Ejecuta `<binario> fix [FIX-ID] --output-dir reports --data-dir data`. Si el sistema usa el binario legacy: `Fix plan is not available on this old system: see <reports>/<host>-<date>/report.md` y código 10 |
| `run.bat fix [FIX-ID]` | Igual en Windows |

`run.sh` y `run.bat` exportan `SA_LAUNCHER=run.sh` o `SA_LAUNCHER=run.bat` para que el reporte
genere el `fix_command` correcto.
