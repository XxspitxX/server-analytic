# Cómo agregar reglas de hardening

Las reglas de configuración segura se definen en `scripts/gen_rules.py` y se generan como YAML
en `internal/rules/packs/*.yaml`. Esos archivos se embeben en el binario al compilar.

## 1. Escribir la regla

Agréguela a la lista que corresponda (`LINUX`, `DISTRO`, `WINDOWS` o `MACOS`):

```python
rule("SA-HARD-LNX-049", "5.2.20", "SSH permite túneles TCP", "low",
     dict(SSHD, type="file_regex", pattern=r"^\s*AllowTcpForwarding\s+yes", expect="absent"),
     "Los túneles permiten saltar controles de red a través del servidor.",
     linux([step("Fijar 'AllowTcpForwarding no' y recargar SSH.", "sudo sed -i ... && sudo systemctl reload ssh")]),
     ("Confirmar la configuración efectiva.", "sudo sshd -T | grep -i allowtcpforwarding"),
     os_family="linux")
```

Reglas obligatorias, que valida `internal/rules/packs_test.go`:

- **Id:** sigue el patrón `SA-HARD-<SO>-NNN`, es único y no se reutiliza.
- **Texto propio:** no copie los CIS Benchmarks. `cis_ref` lleva solo el número de control.
- **Severidad:** `critical`, `high`, `medium`, `low` o `info`. Título de 120 caracteres como
  máximo y `risk` en lenguaje claro.
- **`applies_to.os_family`:** obligatorio. Use `distros=[...]` si la regla solo aplica a
  algunas familias.
- **Remediación y verificación:** obligatorias. Si la severidad es Media o superior,
  `TestRemediationCoverage` exige una variante **no genérica** para cada familia donde aplica.
  La variante `linux` cubre a todas las distribuciones Linux.

## 2. Tipos de verificación

| `type` | Campos | Pasa cuando |
|--------|--------|-------------|
| `file_regex` | `path`, `paths` (admite globs), `pattern`, `expect: present\|absent`, `missing` | El patrón está (o no está) en el contenido, ignorando comentarios |
| `file_perm` | `path`, `max_mode`, `owner` | El modo no excede `max_mode` y el dueño coincide |
| `sysctl` | `key`, `expect`, `op: eq\|ne\|ge\|le\|in`, `values` | El valor de `/proc/sys/...` cumple la condición |
| `service_state` | `service` (o `values` como alternativas), `expect: enabled\|disabled` | Estado de systemd según los enlaces `*.wants` |
| `package_absent` / `package_present` | `packages` | Ningún o algún paquete de la lista está instalado |
| `mount_option` | `mount`, `options` | `/proc/mounts` tiene todas las opciones |
| `registry_value` | `key` (`HKLM\...`), `name`, `expect`, `op` | Solo en Windows |
| `plist_value` | `path`, `key`, `expect`, `op` | macOS, sobre el archivo plist |
| `command_output` | `command` (id de la lista cerrada), `args`, `pattern`, `expect` | Solo comandos de `internal/sysexec/allowlist_*.go` |

`missing` define qué pasa si el archivo o la clave no existen: `skip` (por defecto), `pass` o
`fail`.

## 3. Variables disponibles en los comandos

`{{.Target}}`, `{{.Actual}}`, `{{.Expected}}`, `{{.PkgMgr}}` (apt-get, yum, dnf, zypper, apk o
pacman), `{{.Install}}` y `{{.Remove}}` (el comando de instalar o desinstalar de la familia).

## 4. Generar y probar

```bash
python3 scripts/gen_rules.py      # regenera internal/rules/packs/*.yaml
go test ./internal/rules/ ./internal/remediation/ ./internal/detectors/hardening/
```

Para probar la verificación con un caso real, agregue un fixture en `testdata/hardening/` y un
caso en `internal/detectors/hardening/engine_test.go`.
