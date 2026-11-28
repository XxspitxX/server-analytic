package desktop

// Acciones locales de la consola de análisis (spec 008 US3; research R12 y R17): abrir la
// carpeta de un hallazgo y abrir la terminal del usuario en ella con el comando a la vista.
// Todo va como argumentos separados, nunca dentro de una línea de shell. La herramienta nunca
// escribe ni ejecuta nada en la terminal: el comando oculto `here` solo lo imprime y abre la
// shell interactiva del usuario.

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
)

// MaxHereText es el largo máximo del comando que muestra `here`.
const MaxHereText = 4096

// ErrBadPath indica una ruta relativa o con caracteres de control.
var ErrBadPath = errors.New("ruta inválida (relativa o con caracteres de control)")

// ErrBadText indica un comando demasiado largo o con caracteres de control.
var ErrBadText = errors.New("comando inválido (más de 4 KiB o con caracteres de control)")

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// ValidPath exige una ruta absoluta sin caracteres de control.
func ValidPath(goos, p string) error {
	abs := filepath.IsAbs(p) || strings.HasPrefix(p, "/")
	if goos == "windows" {
		abs = len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
	}
	if p == "" || !abs || hasControl(p) {
		return ErrBadPath
	}
	return nil
}

// ValidText admite tabuladores pero ningún otro carácter de control.
func ValidText(t string) error {
	if len(t) > MaxHereText {
		return ErrBadText
	}
	for _, r := range t {
		if r != '\t' && unicode.IsControl(r) {
			return ErrBadText
		}
	}
	return nil
}

// folderArgv arma el comando que abre el explorador de archivos en cada sistema.
func folderArgv(goos, p string, selectFile bool, look func(string) (string, error)) ([]string, error) {
	if err := ValidPath(goos, p); err != nil {
		return nil, err
	}
	switch goos {
	case "darwin":
		if selectFile {
			return []string{"/usr/bin/open", "-R", p}, nil
		}
		return []string{"/usr/bin/open", p}, nil
	case "windows":
		ex, err := look("explorer.exe")
		if err != nil {
			ex = `C:\Windows\explorer.exe`
		}
		if selectFile {
			return []string{ex, "/select," + p}, nil
		}
		return []string{ex, p}, nil
	default:
		if selectFile {
			if g, err := look("gdbus"); err == nil {
				u := fileURL(p)
				return []string{g, "call", "--session", "--dest", "org.freedesktop.FileManager1", "--object-path",
					"/org/freedesktop/FileManager1", "--method", "org.freedesktop.FileManager1.ShowItems",
					"['" + strings.ReplaceAll(u, "'", "%27") + "']", ""}, nil
			}
			p = filepath.Dir(p)
		}
		if x, err := look("xdg-open"); err == nil {
			return []string{x, p}, nil
		}
		if g, err := look("gio"); err == nil {
			return []string{g, "open", p}, nil
		}
		return nil, errors.New("no se encontró xdg-open ni gio")
	}
}

// fileURL codifica cada segmento de la ruta (espacios, punto y coma, comillas) para el
// argumento GVariant de ShowItems.
func fileURL(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return "file://" + strings.Join(segs, "/")
}

// OpenFolder abre el explorador de archivos en p (seleccionando el archivo si selectFile).
func OpenFolder(p string, selectFile bool) error {
	argv, err := folderArgv(runtime.GOOS, p, selectFile, lookSystem)
	if err != nil {
		return err
	}
	if err := start(argv); err != nil && selectFile && runtime.GOOS == "linux" && strings.HasSuffix(argv[0], "gdbus") {
		// Sin un explorador que atienda ShowItems: se abre la carpeta.
		return OpenFolder(filepath.Dir(p), false)
	} else if err != nil {
		return err
	}
	return nil
}

// start lanza argv separado de esta sesión y sin esperar.
func start(argv []string) error {
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- binarios del sistema con ruta absoluta; argumentos validados y separados
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if runtime.GOOS == "linux" {
		cmd.Env = desktopEnvAll()
	}
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// desktopEnvAll es el entorno de escritorio mínimo para abrir programas gráficos.
func desktopEnvAll() []string {
	var env []string
	for _, k := range []string{"DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "HOME", "LANG", "XAUTHORITY", "SA_TERMINAL", "XDG_CURRENT_DESKTOP"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return append(env, "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
}

// HereArgs son los argumentos del comando oculto `here`. El texto va en base64 para que
// ninguna terminal ni lanzador lo interprete (punto y coma, comillas, guiones).
func HereArgs(exe, dir, text string) []string {
	return []string{exe, "here", "--dir", dir, "--text-b64", base64.StdEncoding.EncodeToString([]byte(text))}
}

// darwinTerminalScript abre Terminal.app con los argumentos recibidos, cada uno citado con
// "quoted form of" (la forma segura de AppleScript). No se interpola nada en el guion y no se
// crea ningún archivo (research R17, C2).
var darwinTerminalScript = []string{
	"on run argv",
	"set cmd to \"\"",
	"repeat with a in argv",
	"set cmd to cmd & quoted form of (a as text) & \" \"",
	"end repeat",
	"tell application \"Terminal\"",
	"activate",
	"do script cmd",
	"end tell",
	"end run",
}

// terminalArgvFor arma el comando que abre una terminal y ejecuta args (separados).
func terminalArgvFor(goos string, args []string, look func(string) (string, error), getenv func(string) string) ([]string, error) {
	switch goos {
	case "darwin":
		argv := []string{"/usr/bin/osascript"}
		for _, l := range darwinTerminalScript {
			argv = append(argv, "-e", l)
		}
		return append(argv, args...), nil
	case "windows":
		ch, err := look("conhost.exe")
		if err != nil {
			return nil, errors.New("no se encontró conhost.exe")
		}
		return append([]string{ch}, args...), nil
	default:
		return linuxTerminalArgv(args, look, getenv)
	}
}

// OpenHere abre la terminal del usuario en dir mostrando text (sin ejecutarlo).
func OpenHere(exe, dir, text string) error {
	if !filepath.IsAbs(exe) {
		return errors.New("ruta del binario no absoluta")
	}
	if err := ValidPath(runtime.GOOS, dir); err != nil {
		return err
	}
	if err := ValidText(text); err != nil {
		return err
	}
	argv, err := terminalArgvFor(runtime.GOOS, HereArgs(exe, dir, text), lookSystem, os.Getenv)
	if err != nil {
		return err
	}
	return start(argv)
}

// StepsArgs son los argumentos que abren la sesión paso a paso de una solución en macOS y
// Windows (en Linux se usa la sesión del enlace "Resolver", con su propio sudo).
func StepsArgs(goos, exe, fixID, outDir, dataDir string, look func(string) (string, error)) ([]string, error) {
	if !reFixID.MatchString(fixID) {
		return nil, ErrInvalidLink
	}
	args := []string{exe, "fix", fixID, "--steps", "--output-dir", outDir}
	if dataDir != "" {
		args = append(args, "--data-dir", dataDir)
	}
	if goos == "darwin" {
		if s, err := look("sudo"); err == nil {
			args = append([]string{s}, args...)
		}
	}
	return args, nil
}

// HereHeader es el encabezado (en inglés: flujo de corrección) que imprime `here`.
func HereHeader(dir, text string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "server-analytic: folder %s\n", dir)
	if text != "" {
		fmt.Fprintf(&b, "Suggested command (not run):\n\n    %s\n\n", text)
	} else {
		b.WriteString("No suggested command for this finding.\n\n")
	}
	b.WriteString("Copy it, check it and run it yourself. Type 'exit' to close.\n")
	return b.String()
}

// resolveShell elige la shell del usuario: $SHELL si es una ruta absoluta sin espacios, que
// existe y figura en shellsFile; si no, /bin/sh. En Windows, %COMSPEC% o cmd.exe. (Misma regla
// que la sesión paso a paso de Apply.)
func resolveShell(getenv func(string) string, shellsFile, goos string) string {
	if goos == "windows" {
		if c := getenv("COMSPEC"); c != "" {
			return c
		}
		return "cmd.exe"
	}
	sh := getenv("SHELL")
	if sh == "" || !filepath.IsAbs(sh) || strings.ContainsAny(sh, " \t") {
		return "/bin/sh"
	}
	if st, err := os.Stat(sh); err != nil || st.IsDir() {
		return "/bin/sh"
	}
	f, err := os.Open(shellsFile) // #nosec G304 -- /etc/shells
	if err != nil {
		return "/bin/sh"
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == sh {
			return sh
		}
	}
	return "/bin/sh"
}

// HereText decodifica el texto de --text-b64.
func HereText(b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", ErrBadText
	}
	t := string(b)
	return t, ValidText(t)
}

// RunHere valida, imprime el encabezado en out, cambia a dir y abre la shell del usuario sin
// argumentos (en Unix reemplaza este proceso). Nunca escribe nada en la shell.
func RunHere(dir, text string, out io.Writer) error {
	if err := ValidPath(runtime.GOOS, dir); err != nil {
		return err
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return fmt.Errorf("la carpeta %s no existe", dir)
	}
	if err := ValidText(text); err != nil {
		return err
	}
	_, _ = io.WriteString(out, HereHeader(dir, text))
	if err := os.Chdir(dir); err != nil {
		return err
	}
	return execShell(resolveShell(os.Getenv, "/etc/shells", runtime.GOOS), dir)
}
