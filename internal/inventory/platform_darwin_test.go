//go:build darwin

package inventory

import (
	"context"
	"testing"

	"server-analytic/internal/sysfs"
)

func TestDarwinPackages(t *testing.T) {
	cs := darwinPackages(context.Background(), sysfs.Dir("../../testdata/darwin"))
	if len(cs) != 2 || cs[0].Name != "Foo" || cs[0].Version != "2.4.1" {
		t.Fatalf("%+v", cs)
	}
}
