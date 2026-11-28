# Data Model: Comandos de solución coherentes (spec 007)

Esquema del reporte: **1.2.0 → 1.3.0**. Todos los campos nuevos son opcionales: un lector
1.2.0 los ignora y un reporte 1.2.0 se sigue leyendo (`fleet`, `report`).

## Component (dependencia de aplicación), campos nuevos

| Campo | Tipo | Valores / reglas |
|---|---|---|
| `origin` | string, opcional | `binary` \| `installed` \| `manifest` \| `toolchain`. Lo fija el parser (research R1). Ausente en reportes viejos = desconocido (se usa la guía actual). |
| `direct` | bool o null, opcional | Solo con `origin = manifest`. `true` directa, `false` transitiva, `null` no se sabe (R5). |
| `owner` | `DepOwner`, opcional | Solo con `origin` `binary`, `installed` o `toolchain` (R2). |
| `env` | `DepEnv`, opcional | Solo con `origin = installed` y ecosistema PyPI (R3). |
| `project_dir` | string, opcional | Carpeta del proyecto: la del lockfile (`manifest`) o la del código (`owner.kind = source`). |
| `test_fixture` | bool, opcional | `true` si la ubicación está en una carpeta de prueba (R9). |

### DepOwner

| Campo | Tipo | Reglas |
|---|---|---|
| `kind` | string | `os_package` \| `snap` \| `flatpak` \| `homebrew` \| `source` \| `toolchain` \| `vendor` \| `cache` (caché de un gestor de paquetes, por ejemplo `.pnpm-store`; agregado al validar con el reporte real) |
| `name` | string | Paquete del SO, nombre del snap, id de flatpak, fórmula, `DisplayName` (Windows) o nombre de la carpeta de la aplicación. Debe pasar `safeargs.Package` para usarse en un comando; si no, solo se muestra. |
| `dir` | string | Carpeta de la aplicación (`vendor`), del código (`source`) o de la instalación (`toolchain`). |
| `manager` | string, opcional | Gestor del SO para `os_package` (`apt-get`, `dnf`, `yum`, `zypper`, `apk`, `pacman`, `brew`). |

### DepEnv

| Campo | Tipo | Reglas |
|---|---|---|
| `kind` | string | `venv` \| `conda` \| `pyenv` \| `framework` \| `base` \| `system` \| `local` \| `broken` |
| `root` | string | Raíz del entorno. |
| `interpreter` | string | Ruta completa del intérprete, comprobada con sysfs. Vacía si `kind` es `system` (se usa el gestor) o `broken`. |
| `scope` | string | `user` \| `system`. `system` ⇒ el paso lleva elevación (R7). |

## Finding (dominio `app_dependencies`), evidencia nueva

| Campo en `evidence` | Tipo | Reglas |
|---|---|---|
| `component.origin`, `component.direct`, `component.owner`, `component.env`, `component.project_dir` | igual que en Component | Copia de lo que el inventario resolvió para esa ubicación. |
| `target_version` | string | La versión de la solución: `pickVersion` de todos los avisos del componente (R6). Es la que usan los pasos y la verificación. `fixed_version` sigue siendo la de ese aviso. |
| `target_dev` | bool | `true` si `target_version` es pseudo-versión o prerelease (R6). |
| `target_release_hint` | string, opcional | Primera versión publicada que la incluye cuando se puede deducir (pseudo-versión de Go → `X.Y.Z`). |
| `test_fixture` | bool | `true` ⇒ `severity = info`. |
| `original_severity` | string | Solo con `test_fixture`. |

## Fix (plan de soluciones)

- `to_version` = `evidence.target_version` del grupo (igual para todos los hallazgos de una
  misma clave `dep:<eco>:<nombre>:<ubicación>`, porque salen del mismo componente).
- Nuevo `to_version_dev` (bool, opcional): copia de `target_dev`. El título agrega
  "(versión de desarrollo)" cuando es `true`.
- Los hallazgos con `test_fixture = true` **no** generan soluciones (R9).
- `guide_only_reason` de `update_dependency` pasa de "requires project-specific steps" a
  uno por origen: `binary`/`vendor` → "update the application that ships this program";
  `installed` → "update it in its own environment"; `manifest` → "update the project's
  dependency file" (en inglés, como los motivos actuales).

## Reglas de validación

- Ningún comando se arma con un nombre, versión o ruta que no pase `safeargs` (S5). Las rutas
  se citan según el sistema (R7); una ruta con caracteres de control deja el paso sin comando.
- `env.interpreter` solo se usa si existe en el momento del análisis.
- `owner.kind = source` exige que `project_dir` exista y tenga el manifiesto correspondiente.
- `direct` se ignora fuera de `origin = manifest`.

## Transiciones

No hay estados nuevos. "Resuelto / no resuelto" sigue saliendo del nuevo análisis de la sesión
paso a paso o de Apply (S7), comparando huellas: si la misma huella sigue presente, la solución
es "no resuelta" y se repiten sus ubicaciones.
