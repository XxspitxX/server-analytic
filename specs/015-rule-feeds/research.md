# Research: Fuentes de reglas configurables y refresco simple

Principio rector: reutilizar lo existente; cero red en el análisis; default = comportamiento actual.

## R1 — Refresco en un paso (FR-001/002)
- **Decisión**: reutilizar `make db-build`/`db-refresh` (spec 014) con `--sources` según la config. El build ya es **resiliente** (errgroup + WARN por fuente caída, como se vio con MalwareBazaar), así que FR-002 ya se cumple.
- **Rationale**: no duplicar el pipeline; el refresco de la base ya existe y tolera fallos de fuente.
- **Alternativas**: un pipeline nuevo (rechazado).

## R2 — Selección/habilitación de fuentes (FR-003/004/009)
- **Decisión**: el motor ya existe: flag `--sources` (`all` o lista) + `parseSources` en `dbbuilder/cli.go`. Se agrega una **config persistente** (archivo) que fija las fuentes habilitadas, con default `all` (seguro). El build la lee (o cae a `DB_SOURCES`/`--sources` como hoy).
- **Rationale**: convierte la selección (hoy flag/env) en **configuración persistente** sin tocar código; mantiene compatibilidad.
- **Alternativas**: solo flag/env (ya existe pero no persistente); config por fuente con muchos campos (sobra para esta iteración).

## R3 — Listar fuentes con última actualización (FR-003)
- **Decisión**: subcomando/vista que lista las fuentes conocidas (nombres de `parseSources`) y, cuando hay una base construida, su `FetchedAt` del **manifiesto** (`vulndb.Source`), que ya se registra por fuente.
- **Rationale**: el dato de "última actualización" ya está en el manifiesto; solo falta exponerlo.
- **Alternativas**: un estado aparte (innecesario).

## R4 — Origen de cada regla (FR-008)
- **Decisión**: cada `AddSource` ya registra nombre/URL/licencia/FetchedAt; se conserva. Las reglas YARA y los avisos ya quedan atribuidos a su fuente.
- **Rationale**: auditable, coherente con spec 012/013; sin cambios de esquema.

## R5 — Distribución y consumo (FR-006/007)
- **Decisión**: la base con las reglas actualizadas se firma y se distribuye por el **zip** (spec 014); el servidor verifica firma e instala atómicamente; el análisis no abre red.
- **Rationale**: reutiliza el canal existente; respeta el Principio I.
