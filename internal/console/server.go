package console

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"server-analytic/internal/broker"
	"server-analytic/internal/console/policy"
	"server-analytic/internal/desktop"
)

// version la fija el Makefile con -ldflags.
var version = "dev"

// Códigos de salida (contracts/console-cli.md).
const (
	exitOK      = 0
	exitUsage   = 10
	exitRuntime = 11
)

// Launcher abre cosas en el escritorio del usuario. En uso normal es internal/desktop; en las
// pruebas, un falso que registra las llamadas.
type Launcher interface {
	OpenFolder(path string, selectFile bool) error
	OpenHere(exe, dir, text string) error
	OpenSteps(exe, fixID, hostID, outDir, dataDir string) error
}

// Console es una consola en marcha.
type Console struct {
	sess     *session
	b        *broker.Client
	hello    broker.Hello
	exe      string
	outDir   string
	dataDir  string
	idle     time.Duration
	launcher Launcher
	ai       *aiState
	fleet    *fleetState
	stopOnce sync.Once
	stopCh   chan string
	idxMu    sync.Mutex
	idxCache map[string]string
}

type options struct {
	port      int
	idle      int
	noBrowser bool
	noSudo    bool
	config    string
	exe       string
	outDir    string
	dataDir   string
}

func parse(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("server-analytic-console", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.IntVar(&o.port, "port", 0, "puerto de 127.0.0.1 (0 = uno libre)")
	fs.IntVar(&o.idle, "idle", 0, "minutos sin uso antes de cerrarse (5–480)")
	fs.BoolVar(&o.noBrowser, "no-browser", false, "solo imprime la dirección")
	fs.BoolVar(&o.noSudo, "no-sudo", false, "no pide sudo para leer los reportes (cobertura reducida)")
	fs.StringVar(&o.config, "config", "", "archivo console.yaml")
	fs.StringVar(&o.exe, "exe", "", "ruta del binario del análisis")
	fs.StringVar(&o.outDir, "output-dir", "./server-analytic-out", "carpeta de los reportes")
	fs.StringVar(&o.dataDir, "data-dir", "", "carpeta de datos de la herramienta")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("argumentos de más: %v", fs.Args())
	}
	if o.port < 0 || o.port > 65535 {
		return o, errors.New("--port fuera de rango (0–65535)")
	}
	if o.idle != 0 && (o.idle < 5 || o.idle > 480) {
		return o, errors.New("--idle fuera de rango (5–480)")
	}
	return o, nil
}

// Main es el punto de entrada de server-analytic-console.
func Main(args []string) int {
	o, err := parse(args, os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		fmt.Fprintln(os.Stderr, "error de uso:", err)
		return exitUsage
	}
	if o.exe == "" {
		if self, err := os.Executable(); err == nil {
			o.exe = siblingAnalyzer(self)
		}
	}
	if o.exe == "" || !filepath.IsAbs(o.exe) {
		fmt.Fprintln(os.Stderr, "Inicie la consola con: server-analytic console")
		return exitUsage
	}
	if f, blocked := policy.Default(o.exe).Blocked(); blocked {
		fmt.Fprintf(os.Stderr, "La consola está deshabilitada por %s.\n", f)
		return exitUsage
	}
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "Ejecute la consola sin sudo: corre como su usuario de escritorio y pedirá sudo solo para leer los reportes.")
		return exitUsage
	}
	// Salvaguarda 1: solo desde una terminal interactiva, también si se ejecuta este binario
	// directamente (no desde tareas programadas, servicios ni scripts sin terminal). El flavor
	// legacy no incluye este binario (se compila desde otro módulo).
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Fprintln(os.Stderr, "La consola solo se inicia desde una terminal interactiva.")
		return exitUsage
	}
	cfg, cfgErr := loadConfig(o)
	if cfgErr != nil {
		fmt.Fprintln(os.Stderr, cfgErr)
	}
	outDir, _ := filepath.Abs(o.outDir)
	dataDir := o.dataDir
	if dataDir != "" {
		dataDir, _ = filepath.Abs(dataDir)
	}
	bargs := []string{"--output-dir", outDir}
	if dataDir != "" {
		bargs = append(bargs, "--data-dir", dataDir)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bp, client, hello, err := startBroker(ctx, o.exe, bargs, !o.noSudo)
	if err != nil {
		fmt.Fprintln(os.Stderr, "No se pudo iniciar la lectura de reportes:", err)
		return exitRuntime
	}
	defer bp.Stop()

	l, err := loopbackListen(cfg.port(o.port))
	if err != nil {
		fmt.Fprintln(os.Stderr, "No se pudo abrir el puerto de loopback:", err)
		return exitRuntime
	}
	port := l.Addr().(*net.TCPAddr).Port
	c := &Console{sess: newSession(port, nil), b: client, hello: hello, exe: o.exe, outDir: outDir, dataDir: dataDir,
		idle: cfg.idle(o.idle), launcher: desktopLauncher{}, stopCh: make(chan string, 1), idxCache: map[string]string{}}
	c.sess.abuse = c.stop
	c.ai = newAIState(cfg, hello.Policies.AI, policyAIBlocked(o.exe))
	c.fleet = newFleetState()
	srv := &http.Server{Handler: c.sess.guard(c.routes()), ReadHeaderTimeout: 10 * time.Second}

	host := "127.0.0.1"
	if l.Addr().(*net.TCPAddr).IP.To4() == nil {
		host = "[::1]"
	}
	base := "http://" + host + ":" + strconv.Itoa(port) + "/"
	c.printStart(os.Stdout, base, cfgErr)
	go func() {
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			c.stop("error del servidor: " + err.Error())
		}
	}()
	if !o.noBrowser && cfg.openBrowser() {
		if err := desktop.OpenBrowser(base); err != nil {
			fmt.Println("No se pudo abrir el navegador: abra la dirección de arriba a mano.")
		}
	}
	c.audit(broker.AuditEvent{Event: broker.EvConsoleStart, Result: "ok", Detail: map[string]any{"port": port}})

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			c.stop("Ctrl+C")
		case <-bp.Done:
			c.stop("el broker terminó")
		case <-ctx.Done():
		}
	}()
	go c.watchIdle(ctx, 15*time.Second)

	reason := <-c.stopCh
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(sctx)
	scancel()
	c.audit(broker.AuditEvent{Event: broker.EvConsoleStop, Result: "ok", Detail: map[string]any{"reason": reason}})
	fmt.Printf("Consola cerrada (%s).\n", reason)
	if reason == "el broker terminó" {
		return exitRuntime
	}
	return exitOK
}

// siblingAnalyzer deduce el binario del análisis junto a la consola (ejecución directa).
func siblingAnalyzer(self string) string {
	if real, err := filepath.EvalSymlinks(self); err == nil {
		self = real
	}
	dir, base := filepath.Dir(self), filepath.Base(self)
	ext := filepath.Ext(base)
	cands := []string{"server-analytic" + ext}
	if rest, ok := cutPrefix(base, "server-analytic-console_"); ok {
		cands = append([]string{"server-analytic_" + rest}, cands...)
	}
	for _, c := range cands {
		p := filepath.Join(dir, c)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

func cutPrefix(s, p string) (string, bool) {
	if len(s) >= len(p) && s[:len(p)] == p {
		return s[len(p):], true
	}
	return s, false
}

// startBroker lanza el broker (con sudo si se pidió) y hace hello. Si sudo falla, sigue sin
// privilegios y lo avisa.
func startBroker(ctx context.Context, exe string, args []string, useSudo bool) (*desktop.Broker, *broker.Client, broker.Hello, error) {
	try := func(sudo bool) (*desktop.Broker, *broker.Client, broker.Hello, error) {
		bp, err := desktop.StartBroker(ctx, exe, args, sudo)
		if err != nil {
			return nil, nil, broker.Hello{}, err
		}
		cl := broker.NewClient(bp.Stdin, bp.Stdout)
		hctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		var h broker.Hello
		if err := cl.Call(hctx, broker.OpHello, broker.HelloArgs{Protocol: broker.Protocol}, &h); err != nil {
			bp.Stop()
			return nil, nil, h, err
		}
		return bp, cl, h, nil
	}
	bp, cl, h, err := try(useSudo)
	if err == nil || !useSudo {
		return bp, cl, h, err
	}
	fmt.Fprintln(os.Stderr, "No se obtuvo sudo: la consola sigue sin privilegios (cobertura reducida).")
	return try(false)
}

func (c *Console) printStart(w io.Writer, base string, cfgErr error) {
	fmt.Fprintf(w, "Consola de análisis: %s\n", base)
	fmt.Fprintf(w, "Código de emparejamiento: %s   (escríbalo en la página; vale una sola vez)\n", c.sess.code)
	fmt.Fprintf(w, "O abra esta dirección en este equipo (vale una sola vez): %sauth?t=%s\n", base, c.sess.token)
	fmt.Fprintf(w, "Solo atiende desde este equipo. Se cierra con Ctrl+C o tras %d min sin uso.\n", int(c.idle.Minutes()))
	if c.hello.Elevated {
		fmt.Fprintln(w, "Lectura de reportes: con privilegios (sudo)")
	} else {
		fmt.Fprintln(w, "Lectura de reportes: sin privilegios: cobertura reducida")
	}
	fmt.Fprintln(w, c.ai.banner())
	if cfgErr != nil {
		fmt.Fprintln(w, "Configuración con errores: la consola sigue sin IA (vea el mensaje de arriba).")
	}
}

// stop pide cerrar la consola (una sola vez).
func (c *Console) stop(reason string) {
	c.stopOnce.Do(func() { c.stopCh <- reason })
}

// watchIdle cierra la consola por inactividad o porque la página se cerró (research R4).
func (c *Console) watchIdle(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if r := c.idleReason(); r != "" {
				c.stop(r)
				return
			}
		}
	}
}

// heartbeatGrace es cuánto se espera sin latidos antes de dar la página por cerrada.
const heartbeatGrace = 3 * time.Minute

func (c *Console) idleReason() string {
	act, hb := c.sess.idle()
	if act >= c.idle {
		return "inactividad"
	}
	if c.sess.isPaired() && hb >= heartbeatGrace {
		return "la página se cerró"
	}
	return ""
}

func (c *Console) audit(ev broker.AuditEvent) {
	ev.Session = c.sess.id
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.b.Call(ctx, broker.OpAudit, ev, nil); err != nil {
		fmt.Fprintln(os.Stderr, "server-analytic: no se pudo registrar", ev.Event+":", err)
	}
}

func policyAIBlocked(exe string) bool {
	_, b := policy.Default(exe).AIBlocked()
	return b
}

// desktopLauncher usa internal/desktop.
type desktopLauncher struct{}

func (desktopLauncher) OpenFolder(path string, selectFile bool) error {
	return desktop.OpenFolder(path, selectFile)
}
func (desktopLauncher) OpenHere(exe, dir, text string) error { return desktop.OpenHere(exe, dir, text) }
func (desktopLauncher) OpenSteps(exe, fixID, hostID, outDir, dataDir string) error {
	return desktop.OpenTerminal(exe, fixID, hostID, outDir, dataDir)
}
