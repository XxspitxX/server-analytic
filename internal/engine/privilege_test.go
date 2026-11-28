package engine

import (
	"testing"

	rs "server-analytic/pkg/reportschema"
)

func TestApplyPrivilege(t *testing.T) {
	doms := []rs.DomainResult{{Domain: rs.DomainAccounts, Status: rs.DomainDone}, {Domain: rs.DomainPersistence, Status: rs.DomainDone}}
	sk := []rs.SkippedCheck{
		{Domain: rs.DomainAccounts, Check: "/etc/shadow", Reason: "r"},
		{Domain: rs.DomainAccounts, Check: "/etc/shadow", Reason: "r"},
	}
	d, s := ApplyPrivilege(doms, sk, rs.PrivilegeLimited)
	if len(s) != 1 || len(d[0].LimitedBy) != 1 || d[0].LimitedBy[0] != rs.LimitedPrivilege || len(d[1].LimitedBy) != 0 {
		t.Fatalf("%+v %+v", d, s)
	}
	d, _ = ApplyPrivilege([]rs.DomainResult{{Domain: rs.DomainAccounts}}, sk, rs.PrivilegeAdmin)
	if len(d[0].LimitedBy) != 0 {
		t.Fatal("como admin no se marca limited_by")
	}
}
