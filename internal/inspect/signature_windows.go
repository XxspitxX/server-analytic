//go:build windows

package inspect

import (
	"context"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SystemSignature verifica la firma Authenticode con WinVerifyTrust (API de solo lectura, sin
// ejecutar ningún programa y sin revisar revocación en línea: no hay red).
func SystemSignature(_ context.Context, path string) Signature {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Signature{Status: "unknown", Detail: err.Error()}
	}
	data := &windows.WinTrustData{
		Size:             uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:         windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE,
		UnionChoice:      windows.WTD_CHOICE_FILE,
		StateAction:      windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&windows.WinTrustFileInfo{
			Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
			FilePath: p16,
		}),
	}
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	switch {
	case verr == nil:
		return Signature{Status: "valid"}
	case errors.Is(verr, windows.Errno(windows.TRUST_E_NOSIGNATURE)):
		return Signature{Status: "unsigned"}
	default:
		return Signature{Status: "invalid", Detail: verr.Error()}
	}
}
