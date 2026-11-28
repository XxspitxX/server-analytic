# Contract: Menú y objetivos `make`

Reemplaza la sección "Menú interactivo" de
[001 contracts/makefile.md](../../001-server-security-scanner/contracts/makefile.md). La tabla
de objetivos no interactivos de ese contrato sigue vigente (FR-010). Este contrato solo le agrega
los objetivos `package`, `analyze` y `sign`.

## Menú (`make`)

```text
server-analytic

  1) Build package for servers
  2) Scan this machine
  0) Exit

  Advanced targets: make help
Choose an option:
```

- Una opción inválida imprime `Invalid option '<x>'. Choose 1, 2 or 0.` y vuelve a pedir.
- Al terminar cada acción se imprime `Press Enter to return to the menu…`.
- EOF en stdin (sin terminal) sale con código 0.

## `make package` (opción 1)

No pide ninguna entrada. Salida en pantalla, en inglés:

```text
Building the server package

[1/6] Keys ........ OK       (0s)   reused
[2/6] Database .... WARN     (14m02s) 3 sources unavailable: alas, elsa, msrc
[3/6] Validate .... OK       (6m40s) integration tests skipped: no container runtime
[4/6] Build ....... OK       (1m55s) 10 main + 5 legacy binaries
[5/6] Sign ........ OK       (3s)   SHA256SUMS signed, 15 SBOMs
[6/6] Zip ......... OK       (9s)

Package ready: dist/server-analytic-v0.3.0.zip (124 MB)
On each server: unzip, then run  sudo ./run.sh   (Windows: run.bat as Administrator)
Full logs: dist/logs/
```

Si una etapa falla:

```text
[3/6] Validate .... FAILED   (2m10s)
      vuln-check: reachable vulnerability GO-2026-1234 in golang.org/x/net
      Action: update the dependency (go get golang.org/x/net@latest), then choose option 1 again.
      --- last 20 lines of dist/logs/validate.log ---
      …
No package was created. The previous package (if any) is unchanged.
```

Códigos de salida:

| Código | Significado |
|--------|-------------|
| 0 | Zip generado (con o sin `WARN`) |
| 1 | Falló una etapa |
| 130 | Interrumpido (Ctrl+C) |

Variables opcionales, que no hacen falta para el uso normal:

| Variable | Efecto |
|----------|--------|
| `DB_SOURCES` | Fuentes de la base (por defecto `all`) |
| `DB_MAX_AGE_DAYS` | Antigüedad máxima antes de reconstruir (por defecto 7) |
| `FORCE_VALIDATE=1` | Ignora el sello de validación y ejecuta todo |

Acciones sugeridas por tipo de falla:

| Etapa / causa | `Action:` |
|---------------|-----------|
| keys: falta `.pub` con `.key` presente | `Restore keys/sa-db.pub from your backup. Do not delete sa-db.key.` |
| database: sin base y sin internet | `Connect this machine to the internet and choose option 1 again.` |
| validate: tests, lint o verify-nonet | `Fix the error shown above (details in dist/logs/validate.log), then choose option 1 again.` |
| validate: no se pudo instalar una herramienta | `Install it manually: <comando>` |
| validate: triage legacy caducado o sin firma | `Review and re-sign legacy/SECURITY-TRIAGE.md (see the reason above), then choose option 1 again.` |
| build | `Check dist/logs/build.log; usually a missing Go toolchain.` |
| sign / zip: falta `zip` | `Install zip (apt install zip / dnf install zip).` |

## `make analyze` (opción 2)

1. Compila si hace falta.
2. Importa `dist/db/latest.sadb` si existe.
3. Analiza este equipo e imprime el resumen en inglés (ver [data-model.md](../data-model.md),
   "Scan Summary").

Avisos previos posibles:

```text
Not running as root: some checks will be skipped. For a full scan run: sudo ./bin/server-analytic scan
No vulnerability database yet: run option 1 first. Scanning without CVE matching.
```

Propaga el código de salida 0-4 del análisis (igual que `make scan`).

## `make paquete`

Alias de `make package`, por compatibilidad.

## `server-analytic-db sign`

```text
server-analytic-db sign --key <archivo.key> <archivo>
```

- Escribe `<archivo>.minisig`, en formato minisign compatible con `minisign -V`.
- Falla si la llave no existe o no se puede leer.
- No sobrescribe una firma existente salvo con `--force`.
