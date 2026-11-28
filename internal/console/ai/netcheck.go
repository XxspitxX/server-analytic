package ai

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Resolver resuelve un nombre a direcciones IP (inyectable en las pruebas).
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// SystemResolver usa el resolvedor del sistema.
func SystemResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// IsLocal indica si la IP es de loopback o de una red privada propia: 127/8, ::1, 10/8,
// 172.16/12, 192.168/16 y fc00::/7. El espacio compartido de los proveedores (CGNAT
// 100.64/10) y las direcciones link-local NO cuentan como locales: exigen allow-remote.
func IsLocal(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate()
}

// Classify resuelve host una vez y dice si alguna IP es remota. Devuelve todas las IPs.
func Classify(ctx context.Context, host string, resolve Resolver) (ips []netip.Addr, remote bool, err error) {
	if ip, perr := netip.ParseAddr(host); perr == nil {
		ips = []netip.Addr{ip}
	} else {
		if resolve == nil {
			resolve = SystemResolver
		}
		if ips, err = resolve(ctx, host); err != nil {
			return nil, false, fmt.Errorf("no se pudo resolver %s: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, false, fmt.Errorf("%s no tiene direcciones", host)
		}
	}
	for _, ip := range ips {
		if !IsLocal(ip) {
			remote = true
		}
	}
	return ips, remote, nil
}

// ErrRemoteNotAllowed indica un proveedor fuera de la red sin allow-remote.
var ErrRemoteNotAllowed = errors.New("proveedor remoto sin allow-remote")

// RemoteError arma el mensaje de contracts/console-config.md.
func RemoteError(name string, ip netip.Addr) error {
	return fmt.Errorf("%w: el proveedor %q está fuera de este equipo y de la red privada (%s). Agregue allow-remote: true si acepta que los datos salgan del equipo", ErrRemoteNotAllowed, name, ip)
}

// PinnedClient devuelve un cliente HTTP que siempre se conecta a ip:port (la IP ya verificada):
// una respuesta DNS posterior no puede cambiar el destino. Ignora HTTP_PROXY, no sigue
// redirecciones y usa serverName para TLS.
func PinnedClient(ip netip.Addr, port string, serverName string, connect, read time.Duration) *http.Client {
	addr := net.JoinHostPort(ip.Unmap().String(), port)
	d := &net.Dialer{Timeout: connect}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", addr)
		},
		TLSClientConfig:       &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   connect,
		ResponseHeaderTimeout: read,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}
