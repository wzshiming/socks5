package socks5

import (
	"errors"
	"net"
	"net/netip"
)

var errNotIPAddress = errors.New("source of the datagram is not an IP address")

// addrPortReader and addrPortWriter are what a net.PacketConn other than a *net.UDPConn may implement, as UDPConn does,
// to spare the net.Addr of each datagram.
type addrPortReader interface {
	ReadFromAddrPort(b []byte) (n int, addr netip.AddrPort, err error)
}

type addrPortWriter interface {
	WriteToAddrPort(b []byte, addr netip.AddrPort) (n int, err error)
}

// ReadFromAddrPort reads as ReadFrom does, from any net.PacketConn, without a net.Addr for the source: the zero AddrPort
// for one that the proxy tells by name.
func (c *UDPConn) ReadFromAddrPort(b []byte) (n int, addr netip.AddrPort, err error) {
	n, addr, _, err = c.readFrom(b)
	if !addr.IsValid() {
		addr = netip.AddrPort{}
	}
	return n, addr, err
}

// WriteToAddrPort writes as WriteTo does, to any net.PacketConn, without a net.Addr for the target.
func (c *UDPConn) WriteToAddrPort(b []byte, addr netip.AddrPort) (n int, err error) {
	if !addr.IsValid() {
		return 0, errMissingAddress
	}
	err = send(b, func(b []byte) ([]byte, error) { return appendAddrPort(b, addr), nil }, c.writeToProxy)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// ReadFromUDPAddrPort implements the net.UDPConn ReadFromUDPAddrPort method.
func (c *UDPConn) ReadFromUDPAddrPort(b []byte) (n int, addr netip.AddrPort, err error) {
	n, addr, _, err = c.readFromUDPAddrPort(b)
	if err == nil && !addr.IsValid() {
		err = errNotIPAddress
	}
	if err != nil {
		return 0, addr, err
	}
	return n, addr, nil
}

func (c *UDPConn) readFromUDPAddrPort(p []byte) (n int, addr netip.AddrPort, name string, err error) {
	udpConn, ok := c.PacketConn.(*net.UDPConn)
	if !ok {
		return 0, addr, "", errUnsupportedMethod
	}
	return receive(p, socketTruncates, func(b []byte) (int, bool, error) {
		n, from, err := udpConn.ReadFromUDPAddrPort(b)
		return n, unmap(from) == c.proxyAddrPort, err
	})
}

// ReadMsgUDPAddrPort implements the net.UDPConn ReadMsgUDPAddrPort method.
func (c *UDPConn) ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error) {
	n, oobn, flags, addr, _, err = c.readMsgUDPAddrPort(b, oob)
	if err == nil && !addr.IsValid() {
		err = errNotIPAddress
	}
	if err != nil {
		return 0, 0, 0, addr, err
	}
	return n, oobn, flags, addr, nil
}

func (c *UDPConn) readMsgUDPAddrPort(p, oob []byte) (n, oobn, flags int, addr netip.AddrPort, name string, err error) {
	udpConn, ok := c.PacketConn.(*net.UDPConn)
	if !ok {
		return 0, 0, 0, addr, "", errUnsupportedMethod
	}
	// The flags would tell of a datagram cut off, which depends on the buffer.
	n, addr, name, err = receive(p, false, func(b []byte) (n int, proxy bool, err error) {
		var from netip.AddrPort
		n, oobn, flags, from, err = udpConn.ReadMsgUDPAddrPort(b, oob)
		return n, unmap(from) == c.proxyAddrPort, err
	})
	return n, oobn, flags, addr, name, err
}

// WriteToUDPAddrPort implements the net.UDPConn WriteToUDPAddrPort method.
func (c *UDPConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (n int, err error) {
	udpConn, ok := c.PacketConn.(*net.UDPConn)
	if !ok {
		return 0, errUnsupportedMethod
	}
	if !addr.IsValid() {
		return 0, errMissingAddress
	}
	err = send(b, func(b []byte) ([]byte, error) { return appendAddrPort(b, addr), nil }, func(b []byte) error {
		_, err := udpConn.WriteToUDPAddrPort(b, c.proxyAddrPort)
		return err
	})
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// WriteMsgUDPAddrPort implements the net.UDPConn WriteMsgUDPAddrPort method.
func (c *UDPConn) WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (n, oobn int, err error) {
	udpConn, ok := c.PacketConn.(*net.UDPConn)
	if !ok {
		return 0, 0, errUnsupportedMethod
	}
	if !addr.IsValid() {
		return 0, 0, errMissingAddress
	}
	err = send(b, func(b []byte) ([]byte, error) { return appendAddrPort(b, addr), nil }, func(b []byte) error {
		_, _, err := udpConn.WriteMsgUDPAddrPort(b, oob, c.proxyAddrPort)
		return err
	})
	if err != nil {
		return 0, 0, err
	}
	return len(b), len(oob), nil
}
