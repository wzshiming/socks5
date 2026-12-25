package socks5

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"
)

var (
	errUnsupportedMethod = errors.New("unsupported method")
	errMissingAddress    = errors.New("missing address")
)

// socketTruncates is whether a socket cuts off a datagram that does not fit, in place of failing its read as on Windows.
const socketTruncates = runtime.GOOS != "windows"

// udpBuffers are the buffers of the datagrams of UDPConn, each lent for one read or write.
var udpBuffers = sync.Pool{New: func() interface{} { return new([]byte) }}

// UDPConn is a UDP association. Its reads and writes may run concurrently.
type UDPConn struct {
	proxyAddress *net.UDPAddr
	// proxyAddrPort is proxyAddress, an IPv4-mapped IP unmapped.
	proxyAddrPort netip.AddrPort
	// defaultTarget is a *net.UDPAddr, or an *address with a name for the proxy to resolve.
	defaultTarget net.Addr
	// targetAddrPort and targetName are defaultTarget as receive returns it.
	targetAddrPort netip.AddrPort
	targetName     string
	control        net.Conn
	net.PacketConn
}

func convertToUDPAddr(addr net.Addr) (*net.UDPAddr, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if ok {
		return udpAddr, nil
	}

	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ips, err := net.LookupIP(host)
		if err != nil {
			return nil, err
		}
		ip = ips[0]
	}

	portInt, err := net.LookupPort("udp", port)
	if err != nil {
		return nil, err
	}
	return &net.UDPAddr{
		IP:   ip,
		Port: portInt,
	}, nil
}

func newUDPConn(raw net.PacketConn, proxyAddress net.Addr, defaultTarget net.Addr, control net.Conn) (*UDPConn, error) {
	proxyAddr, err := convertToUDPAddr(proxyAddress)
	if err != nil {
		return nil, err
	}

	conn := &UDPConn{
		PacketConn:    raw,
		proxyAddress:  proxyAddr,
		proxyAddrPort: unmap(proxyAddr.AddrPort()),
		control:       control,
	}
	if a, ok := defaultTarget.(*address); ok && a.IP == nil && a.Name != "" {
		conn.defaultTarget = a
		conn.targetAddrPort = netip.AddrPortFrom(netip.Addr{}, uint16(a.Port))
		conn.targetName = a.Name
		return conn, nil
	}
	targetAddr, err := convertToUDPAddr(defaultTarget)
	if err != nil {
		return nil, err
	}
	conn.defaultTarget = targetAddr
	target := targetAddr.AddrPort()
	// The addresses of SOCKS5 have no zone.
	conn.targetAddrPort = netip.AddrPortFrom(target.Addr().Unmap().WithZone(""), target.Port())
	return conn, nil
}

// Close closes the connection and the control connection of its association.
func (c *UDPConn) Close() error {
	err := c.PacketConn.Close()
	if c.control != nil {
		c.control.Close()
	}
	return err
}

func unmap(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

// isProxy tells whether a datagram from addr is from the relay of the proxy.
func (c *UDPConn) isProxy(addr net.Addr) bool {
	if udpAddr, ok := addr.(*net.UDPAddr); ok && udpAddr != nil {
		return unmap(udpAddr.AddrPort()) == c.proxyAddrPort
	}
	return addr != nil && addr.String() == c.proxyAddress.String()
}

// receive calls read, which reads a datagram and tells whether it is from the proxy, until that is one with a payload
// to return, and returns its payload in p and its source: an IP and a port, or a name with the port alone. It passes over
// fragments, which RFC 1928 has to be dropped where they are not put together.
//
// truncates tells that read may be given a buffer that cuts the datagram off behind what p takes, not one for any datagram.
func receive(p []byte, truncates bool, read func(b []byte) (n int, proxy bool, err error)) (n int, addr netip.AddrPort, name string, err error) {
	// p itself takes the header as well, when it holds any datagram.
	b := p
	if len(p) < maxUdpPacket {
		size := len(p) + maxHeaderSize
		if size > maxUdpPacket || !truncates {
			size = maxUdpPacket
		}
		buffer := udpBuffers.Get().(*[]byte)
		defer udpBuffers.Put(buffer)
		if cap(*buffer) < size {
			*buffer = make([]byte, size)
		}
		b = (*buffer)[:cap(*buffer)]
	}
	for {
		n, proxy, err := read(b)
		if err != nil {
			return 0, netip.AddrPort{}, "", err
		}
		if !proxy || n < 3 || b[2] != 0 {
			continue
		}
		addr, name, payload, ok := parseAddr(b[3:n])
		if !ok {
			continue
		}
		return copy(p, payload), addr, name, nil
	}
}

// parseAddr parses the address b starts with, and returns the rest of b.
func parseAddr(b []byte) (addr netip.AddrPort, name string, rest []byte, ok bool) {
	if len(b) < 2 {
		return addr, "", nil, false
	}
	start, end := 1, 0
	switch b[0] {
	case ipv4Address:
		end = start + net.IPv4len
	case ipv6Address:
		end = start + net.IPv6len
	case fqdnAddress:
		start = 2
		end = start + int(b[1])
	}
	if end == 0 || len(b) < end+2 {
		return addr, "", nil, false
	}
	var ip netip.Addr
	if b[0] == fqdnAddress {
		name = string(b[start:end])
	} else {
		ip, _ = netip.AddrFromSlice(b[start:end])
	}
	port := uint16(b[end])<<8 | uint16(b[end+1])
	return netip.AddrPortFrom(ip.Unmap(), port), name, b[end+2:], true
}

// send calls write with p behind the header that addr, which appends its address, completes.
func send(p []byte, addr func(b []byte) ([]byte, error), write func(b []byte) error) error {
	buffer := udpBuffers.Get().(*[]byte)
	defer udpBuffers.Put(buffer)
	b, err := addr(append((*buffer)[:0], 0, 0, 0))
	if err != nil {
		return err
	}
	b = append(b, p...)
	*buffer = b
	return write(b)
}

// appendNetAddr appends addr to b, as an IP or as the name it has.
func appendNetAddr(b []byte, addr net.Addr) ([]byte, error) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a != nil {
			if err := checkPort(a.Port); err != nil {
				return nil, err
			}
			return appendAddrPort(b, a.AddrPort()), nil
		}
	case *address:
		if a != nil {
			if err := checkPort(a.Port); err != nil {
				return nil, err
			}
			return appendAddr(b, a)
		}
	}
	return appendAddrWithStr(b, addr.String())
}

// udpAddr is addr as a *net.UDPAddr, whose IP is nil for a name.
func udpAddr(addr netip.AddrPort) *net.UDPAddr {
	return &net.UDPAddr{IP: addr.Addr().AsSlice(), Port: int(addr.Port())}
}

// readFrom reads a datagram from any net.PacketConn, and returns its source as receive does.
func (c *UDPConn) readFrom(p []byte) (n int, addr netip.AddrPort, name string, err error) {
	if _, ok := c.PacketConn.(*net.UDPConn); ok {
		return c.readFromUDPAddrPort(p)
	}
	// Any other net.PacketConn may fail a read of a datagram that does not fit.
	if reader, ok := c.PacketConn.(addrPortReader); ok {
		return receive(p, false, func(b []byte) (int, bool, error) {
			n, from, err := reader.ReadFromAddrPort(b)
			return n, unmap(from) == c.proxyAddrPort, err
		})
	}
	return receive(p, false, func(b []byte) (int, bool, error) {
		n, from, err := c.PacketConn.ReadFrom(b)
		return n, err == nil && c.isProxy(from), err
	})
}

// isTarget tells whether a datagram from addr, or name, is from the default target.
func (c *UDPConn) isTarget(addr netip.AddrPort, name string) bool {
	if c.targetName == "" {
		return addr == c.targetAddrPort && name == ""
	}
	// Only the proxy knows the IP it resolved the name to, and that may differ between datagrams.
	return addr.Port() == c.targetAddrPort.Port() && (addr.Addr().IsValid() || strings.EqualFold(name, c.targetName))
}

// ReadFrom implements the net.PacketConn ReadFrom method.
func (c *UDPConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, source, name, err := c.readFrom(p)
	if err != nil {
		return 0, nil, err
	}
	return n, &address{Name: name, IP: source.Addr().AsSlice(), Port: int(source.Port())}, nil
}

// ReadFromUDP implements the net.UDPConn ReadFromUDP method.
func (c *UDPConn) ReadFromUDP(p []byte) (n int, addr *net.UDPAddr, err error) {
	n, source, _, err := c.readFromUDPAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, udpAddr(source), nil
}

// WriteTo implements the net.PacketConn WriteTo method.
func (c *UDPConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	err = send(p, func(b []byte) ([]byte, error) { return appendNetAddr(b, addr) }, func(b []byte) error {
		return c.writeToProxy(b)
	})
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// writeToProxy writes b, a datagram behind its header, to the relay of the proxy.
func (c *UDPConn) writeToProxy(b []byte) error {
	if writer, ok := c.PacketConn.(addrPortWriter); ok {
		_, err := writer.WriteToAddrPort(b, c.proxyAddrPort)
		return err
	}
	_, err := c.PacketConn.WriteTo(b, c.proxyAddress)
	return err
}

// WriteToUDP implements the net.UDPConn WriteToUDP method.
func (c *UDPConn) WriteToUDP(p []byte, addr *net.UDPAddr) (n int, err error) {
	if _, ok := c.PacketConn.(*net.UDPConn); !ok {
		return 0, errUnsupportedMethod
	}
	return c.WriteTo(p, addr)
}

// Read implements the net.Conn Read method. It passes over datagrams that are not from the target. Of a target that the
// proxy resolves, that is told by the port alone.
func (c *UDPConn) Read(b []byte) (int, error) {
	for {
		n, addr, name, err := c.readFrom(b)
		if err != nil {
			return 0, err
		}
		if c.isTarget(addr, name) {
			return n, nil
		}
	}
}

// Write implements the net.Conn Write method.
func (c *UDPConn) Write(b []byte) (int, error) {
	return c.WriteTo(b, c.defaultTarget)
}

// RemoteAddr implements the net.Conn RemoteAddr method.
func (c *UDPConn) RemoteAddr() net.Addr {
	return c.defaultTarget
}

// SetReadBuffer implements the net.UDPConn SetReadBuffer method.
func (c *UDPConn) SetReadBuffer(bytes int) error {
	udpConn, ok := c.PacketConn.(*net.UDPConn)
	if !ok {
		return errUnsupportedMethod
	}
	return udpConn.SetReadBuffer(bytes)
}

// SetWriteBuffer implements the net.UDPConn SetWriteBuffer method.
func (c *UDPConn) SetWriteBuffer(bytes int) error {
	udpConn, ok := c.PacketConn.(*net.UDPConn)
	if !ok {
		return errUnsupportedMethod
	}
	return udpConn.SetWriteBuffer(bytes)
}

// SetDeadline implements the Conn SetDeadline method.
func (c *UDPConn) SetDeadline(t time.Time) error {
	udpConn, ok := c.PacketConn.(*net.UDPConn)
	if !ok {
		return errUnsupportedMethod
	}
	return udpConn.SetDeadline(t)
}

// SetReadDeadline implements the Conn SetReadDeadline method.
func (c *UDPConn) SetReadDeadline(t time.Time) error {
	udpConn, ok := c.PacketConn.(*net.UDPConn)
	if !ok {
		return errUnsupportedMethod
	}
	return udpConn.SetReadDeadline(t)
}

// SetWriteDeadline implements the Conn SetWriteDeadline method.
func (c *UDPConn) SetWriteDeadline(t time.Time) error {
	udpConn, ok := c.PacketConn.(*net.UDPConn)
	if !ok {
		return errUnsupportedMethod
	}
	return udpConn.SetWriteDeadline(t)
}

// ReadMsgUDP implements the net.UDPConn ReadMsgUDP method.
func (c *UDPConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	n, oobn, flags, source, _, err := c.readMsgUDPAddrPort(b, oob)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	return n, oobn, flags, udpAddr(source), nil
}

// WriteMsgUDP implements the net.UDPConn WriteMsgUDP method.
func (c *UDPConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	udpConn, ok := c.PacketConn.(*net.UDPConn)
	if !ok {
		return 0, 0, errUnsupportedMethod
	}
	if addr == nil {
		return 0, 0, errMissingAddress
	}
	err = send(b, func(b []byte) ([]byte, error) { return appendNetAddr(b, addr) }, func(b []byte) error {
		_, _, err := udpConn.WriteMsgUDP(b, oob, c.proxyAddress)
		return err
	})
	if err != nil {
		return 0, 0, err
	}
	return len(b), len(oob), nil
}
