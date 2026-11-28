# Contract: enlace "Resolver" (Linux)

## Comandos

| Comando | Efecto |
|---------|--------|
| `server-analytic fix --register-link [--output-dir D] [--data-dir D]` | Registra el enlace para el usuario actual. Imprime `Registered server-analytic:// links for <user>.`, la lista `Created: <archivo>` / `Updated: ~/.config/mimeapps.list (+1 line)` y `To remove: server-analytic fix --unregister-link`. Como root: `Run without sudo: the link is registered for your desktop user.`, código 10. Fuera de Linux: `Resolve links are only available on Linux for now.`, código 10 |
| `server-analytic fix --unregister-link` | Deshace exactamente el registro (`Removed: …`). Sin registro: `No link registered for <user>.`, código 0 |
| `server-analytic fix --from-link <url> --output-dir D --data-dir D` | Punto de entrada del escritorio (no se usa a mano). Valida la forma; si es válida, abre una terminal con `--link-session`; si no, la anota en `~/.cache/server-analytic/link.log` y sale con 10 sin abrir nada |
| `server-analytic fix --link-session <FIX-ID> <host_id> --output-dir D --data-dir D` | Interno (dentro de la terminal): compara el host, toma el candado y re-ejecuta `fix <FIX-ID> --wait` (con `sudo` si no es root) |
| `server-analytic fix <FIX-ID> --wait` | Como `fix <FIX-ID>`, y al final `Press Enter to close` |

`run.sh fix --register-link` y `run.sh fix --unregister-link` pasan las opciones al binario con
las carpetas del paquete (`reports/` y `data/`). Se ejecutan **sin** `sudo`.

## Mensajes en la terminal abierta por el enlace

| Situación | Mensaje |
|-----------|---------|
| Host distinto | `This report belongs to another machine (host 3fa1…9c02). This machine is <hostname>. On that server run: sudo ./run.sh fix FIX-XXXXXX` |
| Solución ya abierta | `This fix is already open in another window.` |
| Solución que ya no está en el último análisis | (el de `fix <ID>`) `FIX-XXXXXX is not in the latest scan (it may be resolved)…` |
| Siempre al final | `Press Enter to close` |

## Botón en `report.html`

```html
<button class="fixbtn" type="button"
        data-fix-command="sudo ./run.sh fix FIX-3A9C1E"
        data-fix-link="server-analytic://fix/FIX-3A9C1E?host=<64 hex>">Resolver</button>
```

Comportamiento al pulsar:

1. copia `data-fix-command`;
2. si existe `data-fix-link`, navega a él;
3. muestra el aviso: `Si no se abrió una terminal, el enlace no está registrado en este
   equipo: el comando ya está copiado. Para registrarlo: server-analytic fix --register-link`.

Sin `data-fix-link` (legacy, macOS/Windows, sin `fix_command`): solo copia, como en la
funcionalidad 003. El HTML sigue sin peticiones de red, formularios ni servicios (Principio I).
