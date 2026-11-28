# Contrato: configuración de fuentes de reglas (US2)

## Config (archivo en la estación de build)
- Declara las fuentes **habilitadas** (equivalente a `--sources`: `all` o lista por nombre).
- Default seguro: ausente/`all` → todas (FR-009). Sin config, el comportamiento es el actual.
- No contiene secretos: credenciales opcionales siguen por flag/entorno (enmascaradas).

## Lectura por el build
- `db build`/`db-refresh` lee la config y la traduce a la selección de `parseSources` (reutiliza `--sources`).
- Una fuente deshabilitada se omite; las demás se construyen; si una falla, el build sigue y reporta (resiliencia existente).

## Listar fuentes (FR-003)
- Un subcomando/vista lista: nombre · aporte · habilitada? · última actualización (del manifiesto de la última base, si existe).
- No requiere red: usa la config + el manifiesto local.
