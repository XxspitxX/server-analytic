package accounts

import (
	"context"
	"strings"

	"howett.net/plist"

	"server-analytic/internal/detectors"
	rs "server-analytic/pkg/reportschema"
)

func darwinIssues(ctx context.Context, env *detectors.Env) []Issue {
	var out []Issue
	if b, err := env.FS.ReadFileMax("/Library/Preferences/com.apple.loginwindow.plist", 1<<20); err == nil {
		var p struct {
			GuestEnabled bool `plist:"GuestEnabled"`
		}
		if _, err := plist.Unmarshal(b, &p); err == nil && p.GuestEnabled {
			out = append(out, Issue{Rule: "SA-ACCT-MAC-001", Account: "Guest", Kind: "guest_enabled", Source: "com.apple.loginwindow", Severity: rs.SeverityMedium})
		}
	}
	if env.Exec != nil && env.Exec.Available("dscl-admin") {
		if b, err := env.Exec.Run(ctx, "dscl-admin", ".", "-read", "/Groups/admin", "GroupMembership"); err == nil {
			for _, m := range parseDscl(string(b)) {
				if m != "root" {
					out = append(out, Issue{Rule: "SA-ACCT-MAC-002", Account: m, Kind: "admin_member", Source: "grupo admin", Severity: rs.SeverityInfo})
				}
			}
		}
	}
	return out
}

func parseDscl(s string) []string {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "GroupMembership:"))
	return strings.Fields(s)
}
