// Package malintel arma la ficha de un hallazgo de malware (spec 006): identificación
// (familia, tipo, confianza), veredicto (quitar, actualizar, reinstalar o sin acción) y
// vínculos en el servidor. Todo es offline y de solo lectura; los textos de la base son
// datos descriptivos y nunca se usan como comandos (constitución I, III, S4).
package malintel

import (
	"strings"

	rs "server-analytic/pkg/reportschema"
)

// TypeInfo es la descripción por defecto de un tipo de malware, en español.
type TypeInfo struct {
	Label       string
	Description string
	Entry       string
	Persistence string
	Risk        string
}

// typeInfo tiene una entrada por cada uno de los 10 tipos (FR-017).
var typeInfo = map[string]TypeInfo{
	rs.MalwareMiner: {
		Label:       "Minero",
		Description: "Programa que usa la CPU (o la GPU) del servidor para minar criptomonedas para el atacante. Suele conectarse a un pool de minería y ocultarse con nombres de procesos del sistema.",
		Entry:       "Servicios expuestos con contraseñas débiles o sin autenticación (SSH, Redis, Docker API, paneles web) y aplicaciones web vulnerables.",
		Persistence: "Tareas programadas (cron), servicios systemd, claves SSH agregadas y scripts de arranque.",
		Risk:        "Consumo alto de CPU y electricidad, servicios lentos y, sobre todo, un atacante con acceso al servidor que puede hacer algo peor.",
	},
	rs.MalwareWebshell: {
		Label:       "Webshell",
		Description: "Script dejado en el sitio web que permite al atacante ejecutar comandos en el servidor desde el navegador.",
		Entry:       "Subida de archivos sin validar, plugins o CMS desactualizados y credenciales de administración robadas.",
		Persistence: "El propio archivo en la raíz web; a menudo hay copias con otros nombres y fechas de modificación falsas.",
		Risk:        "Ejecución de comandos con el usuario del servidor web, robo de la base de datos y de los secretos de la aplicación, y punto de partida para tomar el servidor.",
	},
	rs.MalwareBackdoor: {
		Label:       "Puerta trasera o acceso remoto",
		Description: "Programa que da al atacante acceso remoto al servidor (shell inversa, troyano de acceso remoto o un servicio oculto en escucha).",
		Entry:       "Explotación de un servicio, credenciales robadas o un paquete comprometido.",
		Persistence: "Servicios, tareas programadas, claves SSH autorizadas, usuarios nuevos y LD_PRELOAD.",
		Risk:        "Control total del servidor por parte del atacante, con acceso a todos los datos y credenciales.",
	},
	rs.MalwareBotnet: {
		Label:       "Botnet",
		Description: "Programa que suma el servidor a una red de equipos controlados por el atacante, usada para ataques de denegación de servicio, spam o para propagarse.",
		Entry:       "Contraseñas por defecto o débiles (SSH, Telnet) y servicios vulnerables expuestos a internet.",
		Persistence: "Tareas programadas, scripts de arranque y binarios con nombres de procesos del sistema.",
		Risk:        "El servidor ataca a otros, consume ancho de banda y puede terminar en listas negras.",
	},
	rs.MalwareRansomware: {
		Label:       "Ransomware",
		Description: "Programa que cifra los archivos del servidor y pide un rescate para recuperarlos.",
		Entry:       "Accesos remotos expuestos (RDP, SSH, paneles de virtualización) con credenciales robadas o débiles.",
		Persistence: "Se ejecuta una vez con permisos altos; el atacante suele tener otros accesos preparados.",
		Risk:        "Pérdida de datos, interrupción del servicio y posible robo de información antes del cifrado.",
	},
	rs.MalwareRootkit: {
		Label:       "Rootkit",
		Description: "Componente que se esconde en el sistema (módulo del kernel, biblioteca precargada o binario reemplazado) para ocultar procesos, archivos y conexiones del atacante.",
		Entry:       "Requiere que el atacante ya tenga privilegios de administrador.",
		Persistence: "Módulos del kernel, /etc/ld.so.preload y binarios del sistema reemplazados.",
		Risk:        "Las herramientas del propio sistema dejan de ser confiables: el servidor debe considerarse comprometido por completo.",
	},
	rs.MalwareStealer: {
		Label:       "Robo de credenciales",
		Description: "Programa que busca y envía al atacante contraseñas, tokens, llaves SSH, variables de entorno y credenciales de la nube.",
		Entry:       "Paquetes maliciosos instalados como dependencias, binarios descargados y accesos comprometidos.",
		Persistence: "A menudo ninguna: roba los datos y se va. Algunos quedan como tarea programada.",
		Risk:        "Las credenciales robadas permiten al atacante entrar en otros sistemas aunque se limpie este servidor.",
	},
	rs.MalwareHacktool: {
		Label:       "Herramienta de ataque",
		Description: "Herramienta usada por atacantes (o en pruebas de penetración) para escanear, moverse a otros equipos o robar credenciales.",
		Entry:       "La deja un atacante que ya tiene acceso, o un administrador que la usa para pruebas.",
		Persistence: "Normalmente ninguna propia.",
		Risk:        "Si nadie la puso con autorización, indica un atacante activo dentro del servidor.",
	},
	rs.MalwareTest: {
		Label:       "Archivo de prueba",
		Description: "Archivo de prueba antivirus (por ejemplo EICAR): no es malware real, solo sirve para comprobar que la detección funciona.",
		Entry:       "Lo coloca alguien a propósito para probar la detección.",
		Persistence: "Ninguna.",
		Risk:        "Ninguno. Solo hay que retirarlo cuando termine la prueba.",
	},
	rs.MalwareUnknown: {
		Label:       "Tipo desconocido",
		Description: "Archivo detectado como malicioso o sospechoso, sin un tipo conocido en la base offline.",
		Entry:       "Desconocida: revisar cómo llegó el archivo al servidor.",
		Persistence: "Desconocida: revisar tareas programadas, servicios y claves SSH.",
		Risk:        "Posible compromiso del servidor hasta que se confirme lo contrario.",
	},
}

// Type devuelve la información por defecto de un tipo (unknown si no existe).
func Type(t string) TypeInfo {
	if ti, ok := typeInfo[t]; ok {
		return ti
	}
	return typeInfo[rs.MalwareUnknown]
}

// Label devuelve la etiqueta en español de un tipo.
func Label(t string) string { return Type(t).Label }

// HeuristicType mapea una heurística propia a su tipo (research R3).
func HeuristicType(rule string) string {
	switch {
	case strings.HasPrefix(rule, "webshell_"):
		return rs.MalwareWebshell
	case strings.HasPrefix(rule, "reverse_shell_"):
		return rs.MalwareBackdoor
	case rule == "cryptominer_pool":
		return rs.MalwareMiner
	case rule == "dropper_curl_sh":
		return rs.MalwareBackdoor
	}
	return rs.MalwareUnknown
}

// ConfidenceLabel devuelve la etiqueta visible de la confianza (FR-002).
func ConfidenceLabel(c string) string {
	switch c {
	case rs.ConfidenceExact:
		return "Coincidencia exacta"
	case rs.ConfidenceSignature:
		return "Regla de firma"
	case rs.ConfidenceHeuristic:
		return "Heurística: posible falso positivo"
	}
	return c
}
