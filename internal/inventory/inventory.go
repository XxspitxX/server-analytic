// Package inventory obtiene el inventario de software del equipo (paquetes del SO y
// dependencias de aplicaciones) con parsers propios en Go puro y sin dependencias de red,
// y construye el mapa de archivos → paquete dueño.
//
// Nota (research R2, revisado en implementación): los extractores de OSV-SCALIBR enlazan
// transitivamente net/http (plugin/config, gRPC, clientes de registros), lo que rompe la
// verificación automática del Principio I. Por eso solo se usa su paquete "semantic"
// (comparación de versiones) y el inventario se implementa aquí.
package inventory

import (
	"context"
	"sort"
	"sync"

	"server-analytic/internal/platform"
	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

// Component es un componente de software del inventario.
type Component struct {
	rs.Component
	// SourceVersion es la versión del paquete fuente (dpkg "Source: x (ver)"), si difiere.
	SourceVersion string

	// Campos internos de la spec 007 (no van al reporte).

	// MainModule es el módulo principal de un binario Go (buildinfo).
	MainModule string
	// ModulePath es el módulo que declara un go.mod.
	ModulePath string
	// ManifestLine es la línea exacta de requirements*.txt que declara la dependencia.
	ManifestLine string
	// InstallDir es la carpeta de instalación de un programa de Windows (InstallLocation).
	InstallDir string
}

// Result es el inventario de un análisis.
type Result struct {
	OS  []Component
	App []Component
	// FileOwner mapea ruta lógica de archivo → paquete del SO dueño.
	FileOwner map[string]string
	// Manager es el gestor de paquetes detectado (dpkg, rpm, apk, pacman...).
	Managers []string
	// Errors son errores no fatales de extracción.
	Errors []string
	// AppFilesScanned es la cantidad de archivos de manifiesto analizados.
	AppFilesScanned int

	// goModules mapea módulo Go → carpeta de su go.mod (spec 007: binarios con código en el
	// equipo).
	goModules map[string]string
}

// Options configura la recolección.
type Options struct {
	Host     platform.Host
	AppRoots []string
	SkipApps bool
	SkipOS   bool
	// MaxAppDepth limita la profundidad de búsqueda de lockfiles (por defecto 8).
	MaxAppDepth int
	// ExcludeDirs son rutas que no se recorren (la propia herramienta, reportes, base).
	ExcludeDirs []string
}

// DefaultAppRoots son las rutas por defecto de búsqueda de dependencias.
func DefaultAppRoots(osFamily string) []string {
	switch osFamily {
	case "windows":
		return []string{"/inetpub", "/ProgramData", "/Program Files", "/Users"}
	case "darwin":
		return []string{"/Applications", "/opt", "/usr/local", "/Users", "/Library/WebServer"}
	}
	return []string{"/srv", "/opt", "/var/www", "/home", "/usr/local", "/root"}
}

// Collector recolecta el inventario una sola vez por análisis.
type Collector struct {
	fs   *sysfs.FS
	opts Options
	once sync.Once
	res  *Result
	err  error
}

// NewCollector crea un recolector perezoso.
func NewCollector(fs *sysfs.FS, opts Options) *Collector { return &Collector{fs: fs, opts: opts} }

// Get devuelve el inventario (lo calcula la primera vez).
func (c *Collector) Get(ctx context.Context) (*Result, error) {
	c.once.Do(func() { c.res, c.err = Collect(ctx, c.fs, c.opts) })
	return c.res, c.err
}

// Collect ejecuta la extracción.
func Collect(ctx context.Context, fs *sysfs.FS, opts Options) (*Result, error) {
	res := &Result{FileOwner: map[string]string{}, goModules: map[string]string{}}
	if !opts.SkipOS {
		eco := osEcosystem(fs, opts.Host)
		collectOS(ctx, fs, eco, res)
		res.OS = append(res.OS, platformPackages(ctx, fs)...)
	}
	if !opts.SkipApps {
		roots := opts.AppRoots
		if roots == nil {
			roots = DefaultAppRoots(opts.Host.OSFamily)
		}
		depth := opts.MaxAppDepth
		if depth == 0 {
			depth = 8
		}
		collectApps(ctx, fs, roots, depth, opts.ExcludeDirs, res)
		resolveOrigins(fs, res)
	}
	sortComponents(res.OS)
	sortComponents(res.App)
	return res, nil
}

// osEcosystem determina el ecosistema OSV de los paquetes del SO.
func osEcosystem(fs *sysfs.FS, h platform.Host) string {
	if h.IsLinux() && h.Distro.Ecosystem != "" {
		return h.Distro.Ecosystem
	}
	if h.OSFamily == "" || h.IsLinux() {
		return platform.ParseOSRelease(fs).Ecosystem
	}
	return ""
}

func sortComponents(c []Component) {
	sort.Slice(c, func(i, j int) bool {
		if c[i].Ecosystem != c[j].Ecosystem {
			return c[i].Ecosystem < c[j].Ecosystem
		}
		if c[i].Name != c[j].Name {
			return c[i].Name < c[j].Name
		}
		return c[i].Version < c[j].Version
	})
}

func newComp(name, version, eco, purlType, source, loc string) Component {
	c := Component{}
	c.Name, c.Version, c.Ecosystem, c.Source = name, version, eco, source
	if purlType != "" {
		c.PURL = "pkg:" + purlType + "/" + name + "@" + version
	}
	if loc != "" {
		c.Locations = []string{loc}
	}
	return c
}
