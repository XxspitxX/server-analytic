package remediation

// Pasos, comandos y verificación de las dependencias de aplicaciones según su origen y el
// sistema (spec 007, contracts/remediation-commands.md). Función pura: no lee el disco ni
// ejecuta nada. La herramienta NUNCA ejecuta estos comandos: son texto de guía (Principio III).

import (
	"fmt"
	"path"
	"strings"

	"server-analytic/internal/platform"
	"server-analytic/internal/safeargs"
	rs "server-analytic/pkg/reportschema"
)

// DepInput es lo que hace falta para armar la guía de una dependencia.
type DepInput struct {
	// Comp es el componente con Origin, Owner, Env, ProjectDir y Direct ya resueltos.
	Comp rs.Component
	// Path es la ubicación del hallazgo (binario, METADATA o archivo de dependencias).
	Path string
	// Target es la versión de la solución (la mínima que corrige todos los avisos, R6).
	Target string
	// Dev indica que Target es una versión de desarrollo; Hint, la primera publicada.
	Dev  bool
	Hint string
	// ManifestLine es la línea de requirements*.txt que declara la dependencia.
	ManifestLine string
	// ProjectPython es el intérprete del proyecto (venv dentro del proyecto), si hay.
	ProjectPython string
	// Flutter indica que un proyecto Pub es de Flutter.
	Flutter bool
	// WinDrive es la unidad del sistema en Windows ("C:"); vacío = "C:".
	WinDrive string
}

// DepRemediation devuelve los pasos y la verificación de la dependencia. Devuelve nil, nil si
// el componente no tiene origen (se usa la plantilla general).
func DepRemediation(h platform.Host, in DepInput) (*rs.Remediation, *rs.Verification) {
	if in.Comp.Origin == "" {
		return nil, nil
	}
	b := &depBuilder{h: h, in: in}
	switch in.Comp.Origin {
	case rs.OriginBinary:
		b.binary()
	case rs.OriginInstalled:
		b.installed()
	case rs.OriginManifest:
		b.manifest(in.Comp.ProjectDir, in.Path)
		b.redeploy()
	case rs.OriginToolchain:
		b.toolchain()
	}
	rem := &rs.Remediation{Steps: b.steps, OSFamily: h.OSFamily}
	if h.IsLinux() {
		fam := h.Distro.Family
		rem.DistroFamily = &fam
	}
	for i := range rem.Steps {
		rem.Steps[i].Order = i + 1
	}
	return rem, b.verif
}

type depBuilder struct {
	h     platform.Host
	in    DepInput
	steps []rs.RemediationStep
	verif *rs.Verification
}

// --- comillas y rutas (R7) -----------------------------------------------------------------

// QuoteSh cita s para sh con comillas simples. ok=false si tiene caracteres de control.
func QuoteSh(s string) (string, bool) {
	if hasControl(s) {
		return "", false
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'", true
}

// QuotePS cita s para PowerShell con comillas dobles (escapa ` $ y "). ok=false si tiene
// caracteres de control.
func QuotePS(s string) (string, bool) {
	if hasControl(s) {
		return "", false
	}
	r := strings.NewReplacer("`", "``", "$", "`$", `"`, "`\"")
	return `"` + r.Replace(s) + `"`, true
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func (b *depBuilder) win() bool { return b.h.IsWindows() }

// hostPath convierte una ruta lógica ("/Users/u/x") en la ruta del sistema ("C:\Users\u\x").
func (b *depBuilder) hostPath(p string) string {
	if !b.win() || p == "" {
		return p
	}
	d := b.in.WinDrive
	if d == "" {
		d = "C:"
	}
	if strings.HasPrefix(p, "/") {
		return d + strings.ReplaceAll(p, "/", `\`)
	}
	return strings.ReplaceAll(p, "/", `\`)
}

// q cita una ruta lógica para la shell del sistema.
func (b *depBuilder) q(p string) (string, bool) {
	if b.win() {
		return QuotePS(b.hostPath(p))
	}
	return QuoteSh(p)
}

// spec cita un requisito de versión ('pkg>=v' o "pkg>=v").
func (b *depBuilder) spec(s string) string {
	if b.win() {
		return `"` + s + `"`
	}
	return "'" + s + "'"
}

// cd devuelve el comando para ir a la carpeta.
func (b *depBuilder) cd(dir string) (string, bool) {
	qd, ok := b.q(dir)
	if !ok {
		return "", false
	}
	if b.win() {
		return "Set-Location " + qd, true
	}
	return "cd " + qd, true
}

// invoke devuelve la forma de ejecutar un intérprete por ruta ("'x'" en sh, "& \"x\"" en PS).
func (b *depBuilder) invoke(interp string) (string, bool) {
	qi, ok := b.q(interp)
	if !ok {
		return "", false
	}
	if b.win() {
		return "& " + qi, true
	}
	return qi, true
}

func (b *depBuilder) add(desc, cmd string, admin bool, notes ...string) {
	s := rs.RemediationStep{Description: desc, RequiresAdmin: admin}
	if cmd != "" {
		c := cmd
		s.Command = &c
	}
	if n := strings.TrimSpace(strings.Join(notes, " ")); n != "" {
		s.Notes = &n
	}
	b.steps = append(b.steps, s)
}

func (b *depBuilder) verify(desc, cmd string) {
	v := &rs.Verification{Description: desc}
	if cmd != "" {
		c := cmd
		v.Command = &c
	}
	b.verif = v
}

// safe indica si nombre y versión se pueden poner en un comando (S5).
func (b *depBuilder) safe() bool {
	return safeargs.Package(b.in.Comp.Name) && b.in.Target != "" && safeargs.Version(b.in.Target)
}

func (b *depBuilder) target() string {
	if b.in.Target == "" {
		return "la versión corregida"
	}
	return b.in.Target
}

func (b *depBuilder) devNote() string {
	if !b.in.Dev {
		return ""
	}
	if b.in.Hint != "" {
		return fmt.Sprintf("%s es una versión de desarrollo: use %s o posterior cuando esté publicada.", b.in.Target, b.in.Hint)
	}
	return b.in.Target + " es una versión de desarrollo: use la primera versión publicada igual o posterior."
}

func noFixNote(b *depBuilder) string {
	if b.in.Target != "" {
		return ""
	}
	return "Aún no hay versión corregida conocida: reduzca la exposición de la aplicación y vuelva a analizar tras la próxima actualización."
}

func (b *depBuilder) redeploy() {
	b.add("Ejecute las pruebas de la aplicación y vuelva a desplegarla con el archivo de dependencias actualizado.", "", false)
}

func procedure(b *depBuilder) {
	b.verify(fmt.Sprintf("Vuelva a analizar: %s no debe aparecer con %s menor que %s.", b.in.Path, b.in.Comp.Name, b.target()), "")
}

// --- §1 programas compilados -------------------------------------------------------------

func (b *depBuilder) binary() {
	o := b.in.Comp.Owner
	if o == nil {
		o = &rs.DepOwner{Kind: rs.OwnerVendor, Dir: path.Dir(b.in.Path), Name: path.Base(path.Dir(b.in.Path))}
	}
	dep := b.in.Comp.Name
	if dep == "stdlib" {
		dep = "la biblioteca estándar de Go"
	}
	switch o.Kind {
	case rs.OwnerOSPackage:
		b.osPackage(o.Name, fmt.Sprintf("El programa %s es del paquete %s del sistema. Actualice ese paquete: la versión que lo corrige debe traer %s %s o posterior.", b.in.Path, o.Name, dep, b.target()))
	case rs.OwnerSnap, rs.OwnerFlatpak, rs.OwnerHomebrew:
		b.appManager(o, dep)
	case rs.OwnerSource:
		b.source(o, dep)
	case rs.OwnerToolchain:
		b.toolchain()
	case rs.OwnerCache:
		b.add(fmt.Sprintf("El programa %s está en la caché %s (%s), no es una aplicación instalada. Límpiela o bórrela (por ejemplo `pnpm store prune` para el almacén de pnpm); el proyecto que lo usa debe actualizar la dependencia para que traiga %s %s o posterior.",
			b.in.Path, o.Name, b.hostPath(o.Dir), dep, b.target()), "", false, b.devNote())
		procedure(b)
	default:
		b.vendor(o, dep)
	}
}

// osPackage: paso y verificación con el gestor de la distribución (contrato §1a).
func (b *depBuilder) osPackage(pkg, desc string, notes ...string) {
	if !safeargs.Package(pkg) || !b.h.IsLinux() {
		b.add(desc, "", true, notes...)
		b.verify("Confirme que el paquete "+pkg+" quedó actualizado y vuelva a analizar.", "")
		return
	}
	notes = append(notes, "Si la distribución todavía no publica la versión corregida, vigile las actualizaciones del paquete.")
	var cmd, ver string
	switch b.h.Distro.Family {
	case "debian":
		cmd, ver = "sudo apt-get update && sudo apt-get install --only-upgrade "+pkg, `dpkg-query -W -f='${Version}\n' `+pkg
	case "rhel", "oracle", "amazon", "fedora":
		cmd, ver = "sudo "+pkgMgr(b.h)+" upgrade "+pkg, "rpm -q "+pkg
	case "suse":
		cmd, ver = "sudo zypper update "+pkg, "rpm -q "+pkg
	case "alpine":
		cmd, ver = "sudo apk upgrade "+pkg, "apk info -v "+pkg
	case "arch":
		cmd, ver = "sudo pacman -Syu "+pkg, "pacman -Q "+pkg
	}
	b.add(desc, cmd, true, notes...)
	b.verify("La versión instalada del paquete "+pkg+" debe ser la que trae la corrección.", ver)
}

// appManager: snap, flatpak o Homebrew (contrato §1b).
func (b *depBuilder) appManager(o *rs.DepOwner, dep string) {
	desc := fmt.Sprintf("El programa %s es de la aplicación %s (%s). Actualícela: la versión que lo corrige debe traer %s %s o posterior.", b.in.Path, o.Name, o.Kind, dep, b.target())
	if !safeargs.Package(o.Name) {
		b.add(desc, "", false)
		procedure(b)
		return
	}
	switch o.Kind {
	case rs.OwnerSnap:
		b.add(desc, "sudo snap refresh "+o.Name, true)
		b.verify("La revisión instalada del snap debe ser la nueva.", "snap list "+o.Name)
	case rs.OwnerFlatpak:
		if o.Scope == "user" {
			b.add(desc, "flatpak update --user "+o.Name, false)
			b.verify("La versión instalada debe ser la nueva.", "flatpak info --user "+o.Name)
		} else {
			b.add(desc, "sudo flatpak update "+o.Name, true)
			b.verify("La versión instalada debe ser la nueva.", "flatpak info "+o.Name)
		}
	case rs.OwnerHomebrew:
		b.add(desc, "brew upgrade "+o.Name, false)
		b.verify("La versión instalada de la fórmula debe ser la nueva.", "brew list --versions "+o.Name)
	}
}

// source: el código del programa está en el equipo (contrato §1c).
func (b *depBuilder) source(o *rs.DepOwner, dep string) {
	if b.in.Comp.Name == "stdlib" {
		b.add(fmt.Sprintf("El programa %s se compiló desde el código de %s con una versión de Go vulnerable. Compile con Go %s o posterior.", b.in.Path, o.Dir, b.target()), "", false, b.devNote())
		b.add(fmt.Sprintf("Vuelva a compilar el programa y reemplace %s.", b.in.Path), "", false, "Si el proyecto tiene Makefile, normalmente es `make build`.")
		b.verify(fmt.Sprintf("Con la versión de Go usada para compilar (debe ser %s o posterior), vuelva a analizar %s.", b.target(), b.in.Path), "go version")
		return
	}
	manifest := "go.mod"
	if b.in.Comp.Ecosystem == "Maven" {
		manifest = "pom.xml"
	}
	b.add(fmt.Sprintf("El programa %s se compiló desde el código de %s. Actualice ahí %s.", b.in.Path, o.Dir, dep), "", false)
	b.manifest(o.Dir, path.Join(o.Dir, manifest))
	b.add(fmt.Sprintf("Vuelva a compilar el programa y reemplace %s.", b.in.Path), "", false, "Si el proyecto tiene Makefile, normalmente es `make build`.")
	if b.verif != nil {
		b.verif.Description += fmt.Sprintf(" Después de recompilar, vuelva a analizar %s.", b.in.Path)
	}
}

// vendor: aplicación de un proveedor sin paquete conocido (contrato §1d).
func (b *depBuilder) vendor(o *rs.DepOwner, dep string) {
	name := o.Name
	if name == "" {
		name = path.Base(o.Dir)
	}
	b.add(fmt.Sprintf("El programa %s lo instaló la aplicación %s (carpeta %s). Actualícela desde su proveedor o reinstálela; si no la usa, bórrela. La corrección depende del proveedor: debe traer %s %s o posterior.",
		b.in.Path, name, b.hostPath(o.Dir), dep, b.target()), "", false, b.devNote())
	if b.win() && o.Name != "" {
		if qn, ok := QuotePS(o.Name); ok {
			b.add("Opcional: actualizar la aplicación con winget.", "winget upgrade --name "+qn, false, "Si winget está disponible; si no, use el instalador del proveedor.")
		}
	}
	if o.Dir != b.in.Path {
		b.add(fmt.Sprintf("Después de actualizar, borre las versiones viejas de la aplicación que queden en %s.", b.hostPath(o.Dir)), "", false)
	}
	if strings.Contains(b.in.Path, "/go/bin/") && b.in.Comp.Name != "" {
		b.steps[0].Notes = ptr(strings.TrimSpace(deref(b.steps[0].Notes) + " Si lo instaló con go install, reinstálelo con go install <módulo>@latest."))
	}
	procedure(b)
}

// --- §2 paquetes instalados ---------------------------------------------------------------

func (b *depBuilder) installed() {
	e := b.in.Comp.Env
	if e == nil {
		b.add(fmt.Sprintf("Esta copia de %s (%s) no está dentro de un entorno de Python: suele ser una caché o una carpeta descomprimida. Si es una caché, bórrela o límpiela; si la usa una aplicación, actualice esa aplicación para que traiga %s %s o posterior.",
			b.in.Comp.Name, b.hostPath(path.Dir(b.in.Path)), b.in.Comp.Name, b.target()), "", false, noFixNote(b))
		procedure(b)
		return
	}
	switch e.Kind {
	case "system":
		pkg := ""
		if b.in.Comp.Owner != nil {
			pkg = b.in.Comp.Owner.Name
		}
		desc := fmt.Sprintf("%s está instalado en el Python del sistema (paquete %s de la distribución). Actualice ese paquete.", b.in.Comp.Name, pkg)
		if pkg == "" {
			desc = fmt.Sprintf("%s está instalado en el Python del sistema (%s). Actualice el paquete de la distribución que lo trae (por ejemplo python3-%s) con el gestor de paquetes.", b.in.Comp.Name, b.hostPath(e.Root), b.in.Comp.Name)
		}
		b.osPackage(pkg, desc, "No use pip sobre el Python del sistema: puede romper paquetes de la distribución.")
		return
	case "broken":
		from := "el archivo de dependencias de su proyecto"
		if b.in.Comp.ProjectDir != "" {
			from = b.in.Comp.ProjectDir
		}
		b.add(fmt.Sprintf("El entorno %s ya no tiene intérprete (se movió o se borró). Vuelva a crearlo desde %s con %s %s o posterior.", b.hostPath(e.Root), from, b.in.Comp.Name, b.target()), "", false)
		b.verify("Vuelva a analizar: el entorno recreado debe tener "+b.in.Comp.Name+" "+b.target()+" o posterior.", "")
		return
	}
	inv, ok := b.invoke(e.Interpreter)
	admin := e.Scope == "system"
	var notes []string
	if e.Kind == "local" {
		notes = append(notes, "Esta instalación no la gestiona la distribución.")
	}
	if !admin && !userPathOf(e.Root) {
		notes = append(notes, "Ejecútelo como el usuario dueño del entorno, sin sudo.")
	}
	if admin && b.win() {
		notes = append(notes, "Ejecute PowerShell como administrador.")
	}
	notes = append(notes, b.devNote(), noFixNote(b))
	desc := fmt.Sprintf("Actualizar %s a %s o posterior en el entorno %s, con su propio intérprete.", b.in.Comp.Name, b.target(), b.hostPath(e.Root))
	cmd := ""
	if ok && b.safe() {
		cmd = inv + " -m pip install --upgrade " + b.spec(b.in.Comp.Name+">="+b.in.Target)
		if admin && !b.win() {
			cmd = "sudo " + cmd
		}
	}
	b.add(desc, cmd, admin, notes...)
	ver := ""
	if ok && safeargs.Package(b.in.Comp.Name) {
		ver = inv + " -m pip show " + b.in.Comp.Name
	}
	b.verify(fmt.Sprintf("\"Version\" debe ser %s o posterior (mismo intérprete que el paso).", b.target()), ver)
}

// --- §3 archivos de dependencias ---------------------------------------------------------

// manifest agrega los pasos de actualización en el proyecto dir cuyo archivo es file.
func (b *depBuilder) manifest(dir, file string) {
	name, ver := b.in.Comp.Name, b.in.Target
	base := path.Base(file)
	direct := b.in.Comp.Direct == nil || *b.in.Comp.Direct
	cd, okCd := b.cd(dir)
	if okCd {
		b.add("Ir a la carpeta del proyecto: "+b.hostPath(dir), cd, false)
	} else {
		b.add("Ir a la carpeta del proyecto: "+b.hostPath(dir), "", false)
	}
	safe := okCd && b.safe()
	note := strings.TrimSpace(b.devNote() + " " + noFixNote(b))
	upd := fmt.Sprintf("Actualizar %s a la versión corregida (%s).", name, b.target())
	cmd := func(c string) string {
		if safe {
			return c
		}
		return ""
	}
	verify := func(c string) {
		if !okCd || !safeargs.Package(name) {
			c = ""
		}
		b.verify(fmt.Sprintf("La versión resuelta de %s en el proyecto debe ser %s o posterior.", name, b.target()), c)
	}
	override := func(field, install string) {
		b.add(fmt.Sprintf("%s es una dependencia transitiva: no la agregue como directa. Fuerce la versión en package.json con %s y reinstale.", name, field), "", false,
			fmt.Sprintf(`Ejemplo: %s: {"%s": "%s"}. Si sabe qué paquete la trae, actualizar ese paquete es mejor.`, field, name, b.target()), note)
		b.add("Reinstalar las dependencias del proyecto.", install, false)
	}
	switch {
	case base == "package-lock.json" || base == "npm-shrinkwrap.json":
		if direct {
			b.add(upd, cmd("npm install "+name+"@"+ver), false, note)
		} else {
			override(`"overrides"`, "npm install")
		}
		verify("npm ls " + name)
	case base == "yarn.lock":
		if direct {
			b.add(upd, cmd("yarn add "+name+"@"+ver), false, note, "En Yarn 2 o posterior: yarn up "+name+"@"+b.target()+".")
		} else {
			override(`"resolutions"`, "yarn install")
		}
		verify("yarn why " + name)
	case base == "pnpm-lock.yaml":
		if direct {
			b.add(upd, cmd("pnpm update "+name+"@"+ver), false, note)
		} else {
			override(`"pnpm": {"overrides"}`, "pnpm install")
		}
		verify("pnpm why " + name)
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		line := strings.TrimSpace(b.in.ManifestLine)
		if line == "" {
			line = name + "==" + b.in.Comp.Version
		}
		b.add(fmt.Sprintf("En %s, cambie la línea `%s` por `%s>=%s`.", base, line, name, b.target()), "", false, note)
		py := b.projectPython()
		// El nombre del archivo sale del disco analizado: se cita como cualquier ruta (S5).
		qbase, okBase := QuoteSh(base)
		if b.win() {
			qbase, okBase = QuotePS(base)
		}
		install := ""
		if okBase && safeargs.Path("/"+base) {
			install = cmd(py + " -m pip install -r " + qbase)
		}
		b.add("Reinstalar las dependencias con el intérprete del proyecto.", install, false)
		verify(py + " -m pip show " + name)
	case base == "poetry.lock":
		if direct {
			b.add(upd, cmd("poetry add "+b.spec(name+">="+ver)), false, note)
		} else {
			b.add(upd, cmd("poetry update "+name), false, note, "Si la restricción de la dependencia que la trae no lo permite, actualice esa dependencia.")
		}
		verify("poetry show " + name)
	case base == "Pipfile.lock":
		if direct {
			b.add(upd, cmd("pipenv install "+b.spec(name+">="+ver)), false, note)
		} else {
			b.add(upd, cmd("pipenv update "+name), false, note)
		}
		verify("pipenv graph")
	case base == "go.mod":
		b.add(upd, cmd("go get "+name+"@v"+strings.TrimPrefix(ver, "v")+" && go mod tidy"), false, note)
		verify("go list -m " + name)
	case base == "Cargo.lock":
		b.add(upd, cmd("cargo update -p "+name+" --precise "+ver), false, note)
		verify("cargo tree -i " + name)
	case base == "Gemfile.lock":
		b.add(upd, cmd("bundle update "+name+" --conservative"), false, note)
		verify("bundle info " + name)
	case base == "composer.lock":
		if direct {
			b.add(upd, cmd("composer require "+name+":^"+ver), false, note)
		} else {
			b.add(upd, cmd("composer update "+name+" --with-dependencies"), false, note, "Es transitiva: si sabe qué paquete la trae, actualice ese paquete.")
		}
		verify("composer show " + name)
	case base == "packages.lock.json" || strings.HasSuffix(base, ".csproj"):
		b.add(upd, cmd("dotnet add package "+name+" --version "+ver), false, note)
		verify("dotnet list package --include-transitive")
	case base == "pom.xml":
		if direct {
			b.add(upd, cmd("mvn versions:use-dep-version -Dincludes="+name+" -DdepVersion="+ver), false, note)
		} else {
			b.add(fmt.Sprintf("%s es transitiva: fíjela en <dependencyManagement> del pom.xml con la versión %s.", name, b.target()), "", false, note)
		}
		verify("mvn dependency:tree -Dincludes=" + name)
	case base == "pubspec.lock":
		tool := "dart"
		if b.in.Flutter {
			tool = "flutter"
		}
		b.add(upd, cmd(tool+" pub upgrade "+name), false, note)
		verify(tool + " pub deps")
	default:
		b.add(fmt.Sprintf("Actualice %s a %s o posterior en %s.", name, b.target(), b.hostPath(file)), "", false, note)
		b.verify("Vuelva a analizar: "+name+" debe estar en "+b.target()+" o posterior.", "")
	}
}

// projectPython devuelve el intérprete del proyecto citado, o el del sistema.
func (b *depBuilder) projectPython() string {
	if p := b.in.ProjectPython; p != "" {
		if inv, ok := b.invoke(p); ok {
			return inv
		}
	}
	if b.win() {
		return "py -3"
	}
	return "python3"
}

// --- §4 instalación del lenguaje ----------------------------------------------------------

func (b *depBuilder) toolchain() {
	dir := path.Dir(b.in.Path)
	if o := b.in.Comp.Owner; o != nil && o.Dir != "" {
		dir = o.Dir
	}
	b.add(fmt.Sprintf("%s %s está dentro de la instalación de Go en %s. Actualice esa instalación o bórrela si ya no la usa.", b.in.Comp.Name, b.in.Comp.Version, b.hostPath(dir)), "", false)
	b.verify(fmt.Sprintf("Vuelva a analizar: %s no debe aparecer con %s menor que %s.", b.hostPath(dir), b.in.Comp.Name, b.target()), "")
}

// userPathOf indica si la ruta lógica está en la carpeta de un usuario.
func userPathOf(p string) bool {
	return strings.HasPrefix(p, "/home/") || strings.HasPrefix(p, "/root/") || strings.HasPrefix(p, "/Users/")
}

func ptr(s string) *string { return &s }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
