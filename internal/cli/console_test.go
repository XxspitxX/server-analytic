package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"server-analytic/internal/console/ai/configtmpl"
)

func fakeEnv() (consoleEnv, *[]string) {
	var ran []string
	return consoleEnv{
		geteuid: func() int { return 1000 },
		isTTY:   func() bool { return true },
		exe:     func() (string, error) { return "/opt/sa/bin/server-analytic", nil },
		policy:  func(string) (string, bool) { return "", false },
		findBin: func(string) (string, error) { return "/opt/sa/bin/server-analytic-console", nil },
		run: func(bin string, args []string) (int, error) {
			ran = append(ran, bin+" "+strings.Join(args, " "))
			return 0, nil
		},
	}, &ran
}

func runC(t *testing.T, o consoleOpts, env consoleEnv) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	err := runConsole(cmd, &Global{OutputDir: "out", DataDir: "/data"}, o, env)
	return out.String(), err
}

func code(err error) int {
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	return -1
}

func TestConsoleRefusals(t *testing.T) {
	env, ran := fakeEnv()
	env.geteuid = func() int { return 0 }
	if _, err := runC(t, consoleOpts{}, env); code(err) != ExitUsage || !strings.Contains(err.Error(), "sin sudo") {
		t.Errorf("como root: %v", err)
	}
	env, _ = fakeEnv()
	env.isTTY = func() bool { return false }
	if _, err := runC(t, consoleOpts{}, env); code(err) != ExitUsage || !strings.Contains(err.Error(), "terminal interactiva") {
		t.Errorf("sin TTY: %v", err)
	}
	env, _ = fakeEnv()
	env.policy = func(string) (string, bool) { return "/etc/server-analytic/no-console", true }
	if _, err := runC(t, consoleOpts{}, env); code(err) != ExitUsage || !strings.Contains(err.Error(), "no-console") {
		t.Errorf("política: %v", err)
	}
	env, _ = fakeEnv()
	env.findBin = func(string) (string, error) { return "", errors.New("no") }
	if _, err := runC(t, consoleOpts{}, env); code(err) != ExitUsage || !strings.Contains(err.Error(), "server-analytic-console") {
		t.Errorf("sin binario: %v", err)
	}
	if len(*ran) != 0 {
		t.Fatal("ningún rechazo debe lanzar la consola")
	}
}

func TestConsoleRunsBinary(t *testing.T) {
	env, ran := fakeEnv()
	if _, err := runC(t, consoleOpts{port: 4000, noSudo: true, config: "/c.yaml"}, env); err != nil {
		t.Fatal(err)
	}
	got := (*ran)[0]
	for _, want := range []string{"/opt/sa/bin/server-analytic-console ", "--exe /opt/sa/bin/server-analytic", "--data-dir /data", "--port 4000", "--no-sudo", "--config /c.yaml"} {
		if !strings.Contains(got, want) {
			t.Errorf("falta %q en %q", want, got)
		}
	}
}

func TestConsoleTemplate(t *testing.T) {
	env, ran := fakeEnv()
	env.geteuid = func() int { return 0 } // la plantilla no exige nada
	out, err := runC(t, consoleOpts{template: true}, env)
	if err != nil || out != string(configtmpl.Template) || len(*ran) != 0 {
		t.Fatalf("plantilla: %v", err)
	}
}

func TestHereCommandRejects(t *testing.T) {
	root := NewRoot()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"here", "--dir", "relativa", "--text-b64", "eA=="})
	if err := root.Execute(); code(err) != ExitUsage {
		t.Fatalf("here con carpeta relativa: %v", err)
	}
	if strings.Contains(out.String(), "Suggested command") {
		t.Fatal("no debe imprimir nada si la validación falla")
	}
	root = NewRoot()
	root.SetArgs([]string{"here", "--dir", "/tmp", "--text-b64", "%%%"})
	if err := root.Execute(); code(err) != ExitUsage {
		t.Fatalf("here con base64 inválido: %v", err)
	}
}
