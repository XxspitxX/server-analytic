//go:build windows

package accounts

import (
	"context"
	"unsafe"

	"golang.org/x/sys/windows"

	"server-analytic/internal/detectors"
	rs "server-analytic/pkg/reportschema"
)

var (
	netapi32                    = windows.NewLazySystemDLL("netapi32.dll")
	procNetLocalGroupGetMembers = netapi32.NewProc("NetLocalGroupGetMembers")
	procNetUserEnum             = netapi32.NewProc("NetUserEnum")
	procNetApiBufferFree        = netapi32.NewProc("NetApiBufferFree")
)

type localGroupMembersInfo3 struct{ DomainAndName *uint16 }

type userInfo1 struct {
	Name        *uint16
	Password    *uint16
	PasswordAge uint32
	Priv        uint32
	HomeDir     *uint16
	Comment     *uint16
	Flags       uint32
	ScriptPath  *uint16
}

const (
	ufAccountDisable = 0x0002
	ufPasswdNotReqd  = 0x0020
	filterNormal     = 0x0002
)

func windowsIssues(ctx context.Context, env *detectors.Env) []Issue {
	var out []Issue
	// Administrators (SID S-1-5-32-544): se resuelve el nombre localizado.
	sid, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	group := "Administrators"
	if sid != nil {
		if acc, _, _, err := sid.LookupAccount(""); err == nil {
			group = acc
		}
	}
	gp, _ := windows.UTF16PtrFromString(group)
	var buf *byte
	var read, total uint32
	r, _, _ := procNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(gp)), 3, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), 0)
	if r == 0 && buf != nil {
		entries := unsafe.Slice((*localGroupMembersInfo3)(unsafe.Pointer(buf)), read)
		for _, e := range entries {
			out = append(out, Issue{Rule: "SA-ACCT-WIN-001", Account: windows.UTF16PtrToString(e.DomainAndName), Kind: "admin_member", Source: group, Severity: rs.SeverityInfo})
		}
		procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	} else if !env.Admin() {
		env.SkipCheck(rs.DomainAccounts, "miembros de Administradores", "requiere privilegios de administrador")
	}
	buf, read, total = nil, 0, 0
	var resume uint32
	r, _, _ = procNetUserEnum.Call(0, 1, filterNormal, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if (r == 0 || r == 234) && buf != nil {
		users := unsafe.Slice((*userInfo1)(unsafe.Pointer(buf)), read)
		for _, u := range users {
			name := windows.UTF16PtrToString(u.Name)
			enabled := u.Flags&ufAccountDisable == 0
			if enabled && u.Flags&ufPasswdNotReqd != 0 {
				out = append(out, Issue{Rule: "SA-ACCT-WIN-002", Account: name, Kind: "passwd_notreqd", Source: "NetUserEnum", Severity: rs.SeverityHigh})
			}
			if enabled && (name == "Guest" || name == "Invitado") {
				out = append(out, Issue{Rule: "SA-ACCT-WIN-003", Account: name, Kind: "guest_enabled", Source: "NetUserEnum", Severity: rs.SeverityMedium})
			}
		}
		procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	}
	return out
}
