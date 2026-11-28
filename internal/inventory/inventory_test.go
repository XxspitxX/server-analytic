package inventory

import (
	"context"
	"testing"

	"server-analytic/internal/sysfs"
)

func find(cs []Component, name string) *Component {
	for i := range cs {
		if cs[i].Name == name {
			return &cs[i]
		}
	}
	return nil
}

func TestDebian(t *testing.T) {
	fs := sysfs.Dir("../../testdata/inventory/debian")
	res, err := Collect(context.Background(), fs, Options{AppRoots: []string{"/srv"}})
	if err != nil {
		t.Fatal(err)
	}
	o := find(res.OS, "openssl")
	if o == nil {
		t.Fatalf("openssl no encontrado: %+v (errores %v)", res.OS, res.Errors)
	}
	if o.Version != "3.0.11-1~deb12u2" || o.Ecosystem != "Debian:12" {
		t.Fatalf("openssl: %+v", o.Component)
	}
	if res.FileOwner["/usr/bin/openssl"] != "openssl" || res.FileOwner["/usr/bin/bash"] != "bash" {
		t.Fatalf("FileOwner: %v", res.FileOwner)
	}
	l := find(res.App, "lodash")
	if l == nil || l.Version != "4.17.20" || l.Ecosystem != "npm" || l.Source != "app" {
		t.Fatalf("lodash: %+v (app=%+v)", l, res.App)
	}
	if len(l.Locations) == 0 || l.Locations[0] != "/srv/app/package-lock.json" {
		t.Fatalf("ubicación lógica: %v", l.Locations)
	}
}

func TestAlpineAndArch(t *testing.T) {
	res, _ := Collect(context.Background(), sysfs.Dir("../../testdata/inventory/alpine"), Options{SkipApps: true})
	if c := find(res.OS, "libcrypto3"); c == nil || c.Ecosystem != "Alpine:v3.20" {
		t.Fatalf("alpine: %+v %v", res.OS, res.Errors)
	}
	res, _ = Collect(context.Background(), sysfs.Dir("../../testdata/inventory/arch"), Options{SkipApps: true})
	if c := find(res.OS, "openssl"); c == nil || c.Version != "3.3.1-1" {
		t.Fatalf("arch: %+v %v", res.OS, res.Errors)
	}
}
