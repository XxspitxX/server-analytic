# Quickstart: validar el botón "Resolver" (Linux)

Contrato: [contracts/cli-link.md](contracts/cli-link.md).

## 1. Validación del enlace (FR-010)

```bash
go test ./internal/desktop/ -run TestParseLink
```

**Esperado**: solo se acepta `server-analytic://fix/FIX-XXXXXX?host=<64 hex>`, con o sin `/`
antes de `?`. Se rechazan:

- otros esquemas;
- parámetros extra;
- `;`, `$()`, espacios y `%0a`;
- un ID en minúsculas;
- un host corto o en mayúsculas.

## 2. Registro y baja exacta (US1b, FR-012)

```bash
go test ./internal/desktop/ -run 'TestRegister|TestUnregister'
```

**Esperado**, en un `HOME` temporal:

- se crea el `.desktop` y se agrega 1 línea a `mimeapps.list`; las demás líneas quedan intactas;
- al quitar el registro, el árbol queda idéntico al original (comparación byte a byte);
- si había otra aplicación predeterminada para el esquema, se restaura su línea.

## 3. De extremo a extremo sin GUI (US1, US2, SC-002, SC-003)

```bash
go test -tags integration ./tests/integration -run TestResolveLink
```

En Debian 12, con `SA_TERMINAL` apuntando a un script que ejecuta el comando con `script(1)`:

| Caso | Esperado |
|------|----------|
| Enlace válido, mismo host, sin confirmar | Se abre la vista de la solución; nada cambia; `actions.ndjson` registra `cancelled` |
| Enlace válido, mismo host, confirmado (cuarentena EICAR) | `Resolved 1 of 1 findings` |
| Enlace con otro host | `This report belongs to another machine`; nada cambia |
| Enlace malformado | No se abre ninguna terminal; línea en `link.log` |

## 4. El análisis no registra nada (FR-012)

```bash
go test ./tests/nonet/ -run TestScanDoesNotImportDesktop
```

**Esperado**: solo `internal/cli/fix_link.go` importa `internal/desktop`, y el análisis no
depende de él.

## 5. Manual en la estación (escritorio real)

```bash
make analyze                      # genera el reporte
bin/server-analytic fix --register-link
xdg-mime query default x-scheme-handler/server-analytic   # → server-analytic-fix.desktop
xdg-open "$(ls -t server-analytic-out/*/report.html | head -1)"
```

En el navegador, pulsar **Resolver** en una solución.

**Esperado**:

- el navegador pide permiso para abrir el enlace;
- se abre una terminal y `sudo` pide la contraseña;
- aparece la vista de esa solución en menos de 5 s;
- `a` muestra la vista previa y escribir el ID la aplica;
- `Press Enter to close`.

Al final: `bin/server-analytic fix --unregister-link` y `xdg-mime query default …` vacío.
