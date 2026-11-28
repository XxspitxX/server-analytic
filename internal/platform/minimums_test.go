package platform

import "testing"

func TestBelowMainMinimums(t *testing.T) {
	cases := []struct {
		h    Host
		want bool
	}{
		{Host{OSFamily: "linux", Kernel: "2.6.32-754.el6.x86_64"}, true},
		{Host{OSFamily: "linux", Kernel: "3.10.0-1160.el7.x86_64"}, false},
		{Host{OSFamily: "windows", WinBuild: 9600}, true},
		{Host{OSFamily: "windows", WinBuild: 17763}, false},
		{Host{OSFamily: "darwin", OSVersion: "12.7"}, true},
		{Host{OSFamily: "darwin", OSVersion: "14.6"}, false},
	}
	for _, c := range cases {
		if got, _ := BelowMainMinimums(c.h); got != c.want {
			t.Errorf("%+v: got %v", c.h, got)
		}
	}
}
