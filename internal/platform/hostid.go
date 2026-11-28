package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sort"
)

// HostID calcula sha256("server-analytic:" + machineID). Si no hay machine id, usa
// hostname + MAC de la primera interfaz física (net.Interfaces es local: no abre sockets).
// El identificador crudo nunca se expone.
func HostID(machineID, hostname string) string {
	src := machineID
	if src == "" {
		src = "fallback:" + hostname + ":" + firstMAC()
	}
	sum := sha256.Sum256([]byte("server-analytic:" + src))
	return hex.EncodeToString(sum[:])
}

func firstMAC() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var macs []string
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || len(i.HardwareAddr) == 0 {
			continue
		}
		macs = append(macs, i.HardwareAddr.String())
	}
	sort.Strings(macs)
	if len(macs) == 0 {
		return ""
	}
	return macs[0]
}
