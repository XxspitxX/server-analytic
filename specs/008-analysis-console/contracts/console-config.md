# Contrato: `console.yaml`

`server-analytic console --config-template` imprime esta plantilla tal cual. El parser es
estricto: un campo desconocido o un tipo inválido es un error con la línea, y la consola
arranca sin IA (FR-027).

```yaml
# Configuración de la consola de análisis de server-analytic.
# Ubicación por defecto:
#   Linux:   ~/.config/server-analytic/console.yaml   ($XDG_CONFIG_HOME si existe)
#   macOS:   ~/Library/Application Support/server-analytic/console.yaml
#   Windows: %APPDATA%\server-analytic\console.yaml
# Otra ruta: --config <archivo> o la variable SA_CONSOLE_CONFIG.

console:
  idle-minutes: 30          # se cierra sola tras estos minutos sin uso (5–480)
  port: 0                   # puerto de 127.0.0.1; 0 = uno libre. Nunca escucha en otra interfaz.
  open-browser: true        # false = solo imprime la dirección

ai:
  provider: ""              # cuál de "providers" se usa; vacío = sin IA (el chat no aparece)
  context-chars: 24000      # tamaño máximo del contexto enviado por consulta
  providers:
    local:
      transport: openai     # API compatible con OpenAI: vLLM, llama.cpp server, Ollama…
      base-url: "http://127.0.0.1:8040"   # con o sin /v1
      model: ""             # vacío = el primero que sirva el servidor
      connect-timeout-millis: 5000
      read-timeout-millis: 60000
      temperature: 0.2
      max-tokens: 800
      # seed: 42
      # options:            # se envían tal cual a /chat/completions
      #   reasoning_effort: "none"
      allow-remote: false   # obligatorio en true si la dirección no es local ni de red privada
      # api-key-env: OPENAI_API_KEY   # nombre de la variable con la clave; nunca la clave aquí
    # remoto:
    #   transport: openai
    #   base-url: "https://api.ejemplo.com"
    #   model: "modelo-x"
    #   allow-remote: true  # los datos de las consultas SALEN de este equipo (con secretos enmascarados)
    #   api-key-env: EJEMPLO_API_KEY
```

## Validación

| Campo | Regla | Error |
|---|---|---|
| `ai.provider` | Vacío, o una clave de `providers`. | "ai.provider: \"x\" no está en ai.providers (línea N)" |
| `transport` | Solo `openai`. | "transport no soportado" |
| `base-url` | URL `http` o `https` con host, sin `user:pass@`, sin query ni fragmento. | "base-url inválida" |
| `options` | No puede contener `model`, `messages` ni `stream`. | "options no puede cambiar <clave>" |
| `api-key-env` | Nombre de variable válido (`[A-Z_][A-Z0-9_]*`). Si la variable no existe, la consola avisa y sigue sin clave. | |
| `allow-remote` | Se evalúa al iniciar, resolviendo el host (research R11). | "El proveedor \"x\" está fuera de este equipo y de la red privada (<IP>). Agregue allow-remote: true si acepta que los datos salgan del equipo." |
| Rangos numéricos | Ver data-model §7. | "<campo> fuera de rango (min–max)" |

Las opciones de la línea de comando tienen prioridad sobre `console.*`.
