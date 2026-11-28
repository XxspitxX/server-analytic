package cli

// Enlace "Resolver" del reporte HTML (constitución v2.1.1, Principios I y III "Integraciones
// de escritorio"). Es el ÚNICO archivo del paquete cli que importa internal/desktop
// (tests/nonet): el análisis no lo usa.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"

	"server-analytic/internal/desktop"
	"server-analytic/internal/platform"
	"server-analytic/internal/sysfs"
)

type linkOpts struct {
	register, unregister, session, status bool
	fromLink                              string
}

func (o linkOpts) any() bool {
	return o.register || o.unregister || o.session || o.status || o.fromLink != ""
}

// handleLinkFlags atiende los flags del enlace. handled=false si no hay ninguno.
func handleLinkFlags(g *Global, out io.Writer, in io.Reader, o linkOpts, args []string) (bool, error) {
	if !o.any() {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return true, &ExitError{Code: ExitRuntime, Err: err}
	}
	exe, _ = filepath.EvalSymlinks(exe)
	outDir, _ := filepath.Abs(g.OutputDir)
	dataDir, _ := filepath.Abs(g.ResolvedDataDir())
	userName := ""
	if u, err := user.Current(); err == nil {
		userName = u.Username
	}
	switch {
	case o.register:
		if os.Geteuid() == 0 {
			return true, &ExitError{Code: ExitUsage, Err: userMessage("Run without sudo: the link is registered for your desktop user.")}
		}
		res, err := desktop.Register(desktop.RegisterOptions{Exe: exe, OutputDir: outDir, DataDir: dataDir, User: userName, Getenv: os.Getenv})
		if err != nil {
			return true, linkErr(err)
		}
		fmt.Fprintf(out, "Registered server-analytic:// links for %s.\n", userName)
		for _, f := range res.Created {
			fmt.Fprintln(out, "  Created: "+f)
		}
		for _, f := range res.Updated {
			fmt.Fprintln(out, "  Updated: "+f)
		}
		fmt.Fprintln(out, "To remove: server-analytic fix --unregister-link")
		return true, nil
	case o.status:
		st, err := desktop.Status(desktop.RegisterOptions{Getenv: os.Getenv})
		if err != nil {
			return true, linkErr(err)
		}
		if st.Registered {
			fmt.Fprintln(out, "El enlace \"Resolver\" está registrado para este usuario.")
			fmt.Fprintln(out, "  Entrada de escritorio: "+st.DesktopPath)
			fmt.Fprintln(out, "Si al pulsar \"Resolver\" no se abre una terminal, su escritorio puede no tener un manejador de esquemas; use el comando que copia el botón.")
		} else {
			fmt.Fprintln(out, "El enlace \"Resolver\" NO está registrado para este usuario.")
			if st.DesktopExists && !st.MimeHandler {
				fmt.Fprintln(out, "  Falta la asociación del esquema en "+st.MimeappsPath)
			}
			fmt.Fprintln(out, "Regístrelo (sin sudo): server-analytic fix --register-link")
			fmt.Fprintln(out, "Mientras tanto, \"Resolver\" copia el comando para pegarlo en la terminal del servidor.")
		}
		return true, nil
	case o.unregister:
		res, err := desktop.Unregister(desktop.RegisterOptions{Getenv: os.Getenv})
		if err != nil {
			return true, linkErr(err)
		}
		if len(res.Removed) == 0 {
			fmt.Fprintf(out, "No link registered for %s.\n", userName)
		}
		for _, f := range res.Removed {
			fmt.Fprintln(out, "  Removed: "+f)
		}
		return true, nil
	case o.fromLink != "":
		fixID, hostID, err := desktop.ParseLink(o.fromLink)
		if err != nil {
			desktop.LogRejected(o.fromLink)
			return true, &ExitError{Code: ExitUsage, Err: userMessage("Invalid server-analytic link: nothing was opened.")}
		}
		if err := desktop.OpenTerminal(exe, fixID, hostID, outDir, dataDir); err != nil {
			return true, linkErr(err)
		}
		return true, nil
	case o.session:
		code := linkSession(exe, out, in, args, outDir, dataDir)
		if code != 0 {
			return true, &ExitError{Code: code}
		}
		return true, nil
	}
	return false, nil
}

// linkSession corre DENTRO de la terminal abierta por el enlace: compara el host, toma el
// candado y ejecuta `fix <ID> --wait` (con sudo si hace falta).
func linkSession(exe string, out io.Writer, in io.Reader, args []string, outDir, dataDir string) int {
	wait := func() {
		fmt.Fprint(out, "\nPress Enter to close")
		_, _ = bufio.NewReader(in).ReadString('\n')
	}
	if len(args) != 2 || !desktop.ValidIDs(args[0], args[1]) {
		fmt.Fprintln(out, "Invalid link session arguments: nothing was run.")
		wait()
		return ExitUsage
	}
	fixID, hostID := args[0], args[1]
	h := platform.Detect(sysfs.Host())
	if h.HostID != hostID {
		fmt.Fprintf(out, "This report belongs to another machine (host %s…%s). This machine is %s.\nOn that server run: sudo ./run.sh fix %s\n",
			hostID[:4], hostID[len(hostID)-4:], h.Hostname, fixID)
		wait()
		return ExitUsage
	}
	release, err := desktop.Lock(fixID)
	if err != nil {
		if errors.Is(err, desktop.ErrAlreadyOpen) {
			fmt.Fprintln(out, "This fix is already open in another window.")
		} else {
			fmt.Fprintln(out, "Cannot open the fix: "+err.Error())
		}
		wait()
		return ExitUsage
	}
	defer release()
	code, err := desktop.RunFix(exe, fixID, outDir, dataDir)
	if err != nil {
		fmt.Fprintln(out, err.Error())
		wait()
	}
	return code
}

func linkErr(err error) error {
	if errors.Is(err, desktop.ErrUnsupported) {
		return &ExitError{Code: ExitUsage, Err: userMessage("Resolve links are only available on Linux for now.")}
	}
	return &ExitError{Code: ExitRuntime, Err: err}
}
