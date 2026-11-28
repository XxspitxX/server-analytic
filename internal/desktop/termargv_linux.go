//go:build linux

package desktop

// linuxTerminalArgv abre la terminal elegida por FindTerminal (spec 004) con args separados.
func linuxTerminalArgv(args []string, look func(string) (string, error), getenv func(string) string) ([]string, error) {
	term, flag, err := FindTerminal(look, getenv)
	if err != nil {
		return nil, err
	}
	argv := []string{term}
	if flag != "" {
		argv = append(argv, flag)
	}
	return append(argv, args...), nil
}
