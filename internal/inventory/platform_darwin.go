//go:build darwin

package inventory

import (
	"context"
	"path"
	"strings"

	"howett.net/plist"

	"server-analytic/internal/sysfs"
)

// platformPackages lista apps de /Applications (Info.plist) y fórmulas de Homebrew.
func platformPackages(ctx context.Context, fs *sysfs.FS) []Component {
	return darwinPackages(ctx, fs)
}

func darwinPackages(ctx context.Context, fs *sysfs.FS) []Component {
	var out []Component
	for _, app := range fs.Glob("/Applications/*.app") {
		if ctx.Err() != nil {
			break
		}
		b, err := fs.ReadFileMax(path.Join(app, "Contents/Info.plist"), 4<<20)
		if err != nil {
			continue
		}
		var info struct {
			ID      string `plist:"CFBundleIdentifier"`
			Name    string `plist:"CFBundleName"`
			Version string `plist:"CFBundleShortVersionString"`
		}
		if _, err := plist.Unmarshal(b, &info); err != nil || info.Version == "" {
			continue
		}
		name := info.Name
		if name == "" {
			name = strings.TrimSuffix(path.Base(app), ".app")
		}
		c := newComp(name, info.Version, "macOS", "", "os", app)
		if info.ID != "" {
			id := info.ID
			c.OwnerPackage = &id
		}
		out = append(out, c)
	}
	for _, cellar := range []string{"/opt/homebrew/Cellar", "/usr/local/Cellar"} {
		for _, f := range fs.Glob(cellar + "/*/*") {
			out = append(out, newComp(path.Base(path.Dir(f)), path.Base(f), "Homebrew", "brew", "os", f))
		}
	}
	return out
}
