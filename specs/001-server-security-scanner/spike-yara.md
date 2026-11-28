# Spike T007: motor YARA en Go puro

**Fecha**: 2026-11-19 | **Decisión**: **Plan A, Yargo** (`github.com/sansecio/yargo` **v0.4.3**)

## Qué se verificó

| Criterio | Resultado |
|----------|-----------|
| Licencia | MIT (Copyright 2026 Sansec): compatible con la distribución |
| Importable como librería | Sí: paquetes `parser` y `scanner` (API compatible con go-yara: `Compile`, `ScanMem`, `ScanFile`, `MatchRules`) |
| Sin cgo | Sí, en los paquetes que usamos. `hillu/go-yara` solo aparece en `cmd/` del repo (benchmarks), que no se importan. Las regex usan go-re2 compilado a Wasm (wazero, Go puro) |
| Compila con `CGO_ENABLED=0` | linux/amd64, linux/386, linux/arm (GOARM=6 y 7), linux/arm64, windows/amd64, windows/386 y darwin/arm64: todos OK |
| Regla EICAR (string literal) | Coincide |
| Regla de webshell con regex (`/eval\s*\(\s*base64_decode\s*\(/`) | Coincide |
| Prueba automatizada | `internal/detectors/malware/spike_test.go` (`TestYargoSpike`) pasa |

## Limitaciones encontradas, que el builder de la base debe filtrar (T128)

- Las regex con el modificador `nocase` dan el error `regex requires full buffer scan` al
  compilar. Con `CompileOptions{SkipInvalidRegex: true}` se omiten sin abortar.
- Las regex sin "átomos" literales de 3 o más bytes se rechazan por el mismo motivo.
- Los módulos YARA (`pe`, `elf`, `math`, `hash`…) no están en la lista de funciones que
  soporta: las reglas que los usen se descartan.

`server-analytic-db build` compila las reglas con Yargo, descarta las incompatibles y registra
`yara_rules_loaded` y `yara_rules_dropped` en el manifest. En tiempo de análisis, el escáner
usa `SkipInvalidRegex: true` como segunda defensa.

## Pendiente de medir con el corpus real (en T128)

El porcentaje de reglas de YARA-Forge *core* que compila se medirá al implementar el builder,
porque requiere descargar el paquete de reglas. Si es menor al 50 %, se reevalúa el plan B
(`kgwinnup/go-yara`) **solo como complemento**, no como reemplazo.

## Costos

Agrega `github.com/wasilibs/go-re2` y `github.com/tetratelabs/wazero` (Go puro). El binario
crece varios MB por el runtime Wasm. Se acepta: es la única forma de tener regex compatibles
con YARA sin cgo.
