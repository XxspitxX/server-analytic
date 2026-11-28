//go:build !linux

package desktop

import "errors"

// linuxTerminalArgv solo existe en Linux; en otros sistemas terminalArgvFor usa su propia vía.
func linuxTerminalArgv([]string, func(string) (string, error), func(string) string) ([]string, error) {
	return nil, errors.New("terminal no soportada en este sistema")
}
