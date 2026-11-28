# Data Model: Fuentes de reglas configurables

Reutiliza entidades existentes; el único nuevo es el archivo de configuración.

## Entidades existentes (reutilizadas)
- **Source** (`dbbuilder/sources`, interfaz): `Name()` + `Fetch(...)`. Fuentes: osv, osv:<Eco>, kev, epss, eol, arch, alas, elsa, msrc, malwarebazaar, yara.
- **vulndb.Source** (manifiesto, ya existe): `Name`, `URL`, `FetchedAt`, `Records`, `SHA256`, `License` — la base del "listar con última actualización".

## Entidad nueva
- **Config de fuentes** (archivo en el build): lista de fuentes **habilitadas**.
  - Formato simple (p. ej. una lista equivalente a `--sources`: `all` o `osv,kev,epss,…`).
  - **Default seguro**: ausente o `all` → todas las fuentes (comportamiento actual).
  - La credencial opcional (p. ej. abuse.ch) NO va en este archivo en texto plano: sigue por flag/entorno enmascarado.

## Reglas
- Sin config → `all` (FR-009): idéntico a hoy.
- Una fuente deshabilitada se omite del build; la base y el reporte de build lo reflejan.
- Listar muestra: nombre, qué aporta, habilitada/no, y última actualización (del manifiesto si hay base).
