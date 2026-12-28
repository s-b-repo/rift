package transport

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

// PacketTransport abstracts a Layer-3 raw IP packet socket (no TCP/UDP ports).
type PacketTransport interface {
	ReadPacket(buf []byte) (n int, src net.IP, err error)
	WritePacket(pkt []byte, dst net.IP) error
	LocalIP() net.IP
	Proto() int
	Close() error
}

// RawIPTransport sends and receives RIFT packets directly over Layer-3 IP
// using POSIX raw IP sockets (e.g., IPv4 protocol 253 per RFC 3692).
type RawIPTransport struct {
	conn    *net.IPConn
	localIP net.IP
	proto   int
	isIPv6  bool
}

// OpenRawIP opens a raw IP socket bound to bindAddr (e.g. "0.0.0.0", "127.0.0.1", "::")
// on the specified IP protocol number (default 253).
func OpenRawIP(bindAddr string, proto int) (*RawIPTransport, error) {
	if proto < 1 || proto > 255 {
		return nil, fmt.Errorf("rift: invalid IP protocol number %d (must be 1..255)", proto)
	}

	var ip net.IP
	isIPv6 := false
	if bindAddr == "" {
		ip = net.IPv4zero
	} else {
		ip = net.ParseIP(bindAddr)
		if ip == nil {
			resolved, err := net.ResolveIPAddr("ip", bindAddr)
			if err != nil {
				return nil, fmt.Errorf("rift: resolve bind address %q: %w", bindAddr, err)
			}
			ip = resolved.IP
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		} else {
			isIPv6 = true
		}
	}

	family := "ip4"
	if isIPv6 {
		family = "ip6"
	}
	network := fmt.Sprintf("%s:%d", family, proto)

	conn, err := net.ListenIP(network, &net.IPAddr{IP: ip})
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return nil, fmt.Errorf("rift: permission denied opening raw IP socket (%s): run as root (sudo) or grant CAP_NET_RAW with `sudo setcap cap_net_raw+ep <binary>`: %w", network, err)
		}
		return nil, fmt.Errorf("rift: listen raw IP (%s): %w", network, err)
	}

	// Best-effort socket buffer tuning to minimize kernel drops during bursts.
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)

	return &RawIPTransport{
		conn:    conn,
		localIP: ip,
		proto:   proto,
		isIPv6:  isIPv6,
	}, nil
}

func (r *RawIPTransport) ReadPacket(buf []byte) (int, net.IP, error) {
	n, addr, err := r.conn.ReadFromIP(buf)
	if err != nil {
		return 0, nil, err
	}
	if addr == nil || addr.IP == nil {
		return n, nil, nil
	}
	ip := addr.IP
	if ip4 := ip.To4(); ip4 != nil {
		ip = append(net.IP(nil), ip4...)
	} else {
		ip = append(net.IP(nil), ip...)
	}
	return n, ip, nil
}

func (r *RawIPTransport) WritePacket(pkt []byte, dst net.IP) error {
	if dst == nil {
		return errors.New("rift: nil destination IP")
	}
	if !r.isIPv6 {
		if ip4 := dst.To4(); ip4 != nil {
			dst = ip4
		}
	}
	_, err := r.conn.WriteToIP(pkt, &net.IPAddr{IP: dst})
	return err
}

func (r *RawIPTransport) LocalIP() net.IP { return r.localIP }
func (r *RawIPTransport) Proto() int      { return r.proto }
func (r *RawIPTransport) Close() error    { return r.conn.Close() }
