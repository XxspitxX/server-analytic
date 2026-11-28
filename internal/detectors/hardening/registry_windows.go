//go:build windows

package hardening

import (
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"

	"server-analytic/internal/rules"
)

// registryValue lee un valor del registro: key "HKLM\\SOFTWARE\\...", name.
func registryValue(c rules.Check) Result {
	root := registry.LOCAL_MACHINE
	p := c.Key
	switch {
	case strings.HasPrefix(p, `HKLM\`):
		p = strings.TrimPrefix(p, `HKLM\`)
	case strings.HasPrefix(p, `HKCU\`):
		root, p = registry.CURRENT_USER, strings.TrimPrefix(p, `HKCU\`)
	}
	target := c.Key + `\` + c.Name
	k, err := registry.OpenKey(root, p, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return missing(c, target)
	}
	defer k.Close()
	var actual string
	if s, _, err := k.GetStringValue(c.Name); err == nil {
		actual = s
	} else if n, _, err := k.GetIntegerValue(c.Name); err == nil {
		actual = strconv.FormatUint(n, 10)
	} else {
		return missing(c, target)
	}
	if compare(actual, c) {
		return Result{Status: Pass, Target: target}
	}
	return Result{Status: Fail, Target: target, Expected: expectedText(c), Actual: actual}
}
