//go:build !race

package socks5

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// Datagrams take no allocation where the conn below takes an AddrPort. The race detector has a sync.Pool drop buffers at
// random, so that this holds without it alone.
func TestUDPAddrPortAllocations(t *testing.T) {
	raw, relay := listenUDPPair(t)
	target := netip.MustParseAddrPort("192.0.2.1:53")
	packet, to, buf := udpPacket(t, target.String(), []byte("ping")), raw.LocalAddr(), make([]byte, 1<<16)
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	relay.SetDeadline(time.Now().Add(5 * time.Second))
	for name, conn := range map[string]net.PacketConn{"socket": raw, "AddrPort": addrPortConn{raw, raw.(*net.UDPConn)}} {
		c, err := newUDPConn(conn, relay.LocalAddr(), net.UDPAddrFromAddrPort(target), nil)
		if err != nil {
			t.Fatal(err)
		}
		if allocs := testing.AllocsPerRun(100, func() {
			c.WriteToAddrPort(packet[:4], target)
			relay.(*net.UDPConn).ReadFromUDPAddrPort(buf)
			relay.WriteTo(packet, to)
			c.ReadFromAddrPort(buf)
		}); allocs != 0 {
			t.Errorf("%s: a write and a read take %v allocations", name, allocs)
		}
	}
}
