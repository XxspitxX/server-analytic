package remediation

import "testing"

func TestFixCommand(t *testing.T) {
	cases := []struct {
		eco, name, fixed, manifest string
		flutter                    bool
		want                       string
	}{
		{"Pub", "http", "1.2.1", "pubspec.lock", true, "flutter pub upgrade http"},
		{"Pub", "http", "1.2.1", "pubspec.lock", false, "dart pub upgrade http"},
		{"Go", "github.com/x/y", "1.2.3", "go.mod", false, "go get github.com/x/y@v1.2.3 && go mod tidy"},
		{"PyPI", "ctx", "0.2.7", "requirements.txt", false, "pip install 'ctx>=0.2.7'"},
		{"PyPI", "x;id", "1.0", "requirements.txt", false, ""},
		{"npm", "a", "1.0$(id)", "package-lock.json", false, ""},
	}
	for _, c := range cases {
		if got := FixCommand(c.eco, c.name, c.fixed, c.manifest, c.flutter); got != c.want {
			t.Errorf("%s %s → %q, se esperaba %q", c.eco, c.name, got, c.want)
		}
	}
	if got := RemoveCommand("Pub", "evil", "pubspec.lock", true); got != "flutter pub remove evil" {
		t.Fatal(got)
	}
	if got := RemoveCommand("Go", "github.com/e/vil", "go.mod", false); got != "go get github.com/e/vil@none && go mod tidy" {
		t.Fatal(got)
	}
	if RemoveCommand("npm", "x y", "", false) != "" {
		t.Fatal("nombre inválido")
	}
}
