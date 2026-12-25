package socks5

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordConn records each write of a conn.
type recordConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *recordConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), b...))
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *recordConn) recorded() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return fmt.Sprintf("%q", c.writes)
}

// Each message of the handshake is one write, of the client and of the server.
func TestHandshakeWritesEachMessageAtOnce(t *testing.T) {
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	near, far := net.Pipe()
	client, served := &recordConn{Conn: near}, &recordConn{Conn: far}
	server := NewServer()
	server.Authentication = UserAuth("me", "secret")
	server.ProxyDial = func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("tcp4", target.Addr().String())
	}
	go server.ServeConn(served)

	dialer, err := NewDialer("socks5h://me:secret@192.0.2.1:1080")
	if err != nil {
		t.Fatal(err)
	}
	dialer.ProxyDial = func(context.Context, string, string) (net.Conn, error) { return client, nil }
	conn, err := dialer.Dial("tcp", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	want := fmt.Sprintf("%q", []string{"\x05\x02\x00\x02", "\x01\x02me\x06secret", "\x05\x01\x00\x03\x0bexample.com\x00\x50"})
	if got := client.recorded(); got != want {
		t.Errorf("the client wrote %s, want %s", got, want)
	}
	served.mu.Lock()
	defer served.mu.Unlock()
	if w := served.writes; len(w) != 3 || string(w[0]) != "\x05\x02" || string(w[1]) != "\x01\x00" || len(w[2]) != 10 || string(w[2][:8]) != "\x05\x00\x00\x01\x7f\x00\x00\x01" {
		t.Errorf("the server wrote %q, want each message at once", w)
	}
}

// noDeadlineConn has no deadlines, as a conn through SSH.
type noDeadlineConn struct{ net.Conn }

func (noDeadlineConn) SetDeadline(time.Time) error { return errors.New("no deadlines") }

// A proxy that never answers holds a dial no longer than its context or its timeout.
func TestDialEndsWithContext(t *testing.T) {
	for name, scenario := range map[string]struct {
		wrap    func(net.Conn) net.Conn
		timeout time.Duration
		cancel  bool
		want    error
	}{
		"canceled":                      {wrap: func(c net.Conn) net.Conn { return c }, cancel: true, want: context.Canceled},
		"canceled without deadlines":    {wrap: func(c net.Conn) net.Conn { return noDeadlineConn{c} }, cancel: true, want: context.Canceled},
		"past timeout without deadline": {wrap: func(c net.Conn) net.Conn { return noDeadlineConn{c} }, timeout: 20 * time.Millisecond, want: os.ErrDeadlineExceeded},
		"past timeout":                  {wrap: func(c net.Conn) net.Conn { return c }, timeout: 20 * time.Millisecond, want: os.ErrDeadlineExceeded},
	} {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(name+" "+network, func(t *testing.T) {
				near, far := net.Pipe()
				defer far.Close()
				drained := make(chan struct{})
				go func() {
					defer close(drained)
					io.Copy(io.Discard, far)
				}()
				dialer := &Dialer{Timeout: scenario.timeout, ProxyDial: func(context.Context, string, string) (net.Conn, error) {
					return scenario.wrap(near), nil
				}}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if scenario.cancel {
					time.AfterFunc(20*time.Millisecond, cancel)
				}
				done := make(chan error, 1)
				go func() {
					_, err := dialer.DialContext(ctx, network, "192.0.2.1:80")
					done <- err
				}()
				select {
				case err := <-done:
					if !errors.Is(err, scenario.want) {
						t.Fatalf("the dial fails with %v, want %v", err, scenario.want)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("the dial goes on")
				}
				select {
				case <-drained:
				case <-time.After(5 * time.Second):
					t.Fatal("the conn to the proxy stays open")
				}
			})
		}
	}
}

// A conn is not closed by a context that ends after its dial.
func TestDialOutlivesContext(t *testing.T) {
	server, err := NewSimpleServer("socks5://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	echo := listenEcho(t)
	dialer, err := NewDialer(server.ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := dialer.DialContext(ctx, "udp", echo.String())
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	sizes := []int{0, 1, 1200, 9000}
	// macOS sends no datagram of more than 9216 bytes, unless net.inet.udp.maxdgram is raised.
	if runtime.GOOS != "darwin" {
		sizes = append(sizes, 60000)
	}
	for _, size := range sizes {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		if n, err := conn.Write(payload); n != size || err != nil {
			t.Fatalf("wrote %d of %d bytes: %v", n, size, err)
		}
		// Into a buffer larger than any datagram, and into one that just fits it.
		buf := make([]byte, 1<<16)
		if size%2 == 1 || size == 9000 {
			buf = buf[:size]
		}
		n, err := conn.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], payload) {
			t.Fatalf("read %d bytes, %v, want the %d sent", n, err, size)
		}
	}
	conn.Write([]byte("datagram"))
	short := make([]byte, 4)
	if n, err := conn.Read(short); err != nil || string(short[:n]) != "data" {
		t.Fatalf("read %q, %v, want the start of the datagram", short[:n], err)
	}
}

func listenEcho(t *testing.T) net.Addr {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		b := make([]byte, 1<<16)
		for {
			n, addr, err := conn.ReadFrom(b)
			if err != nil {
				return
			}
			conn.WriteTo(b[:n], addr)
		}
	}()
	return conn.LocalAddr()
}

// Fragments are dropped, not taken for datagrams of their own.
func TestUDPReadDropsFragments(t *testing.T) {
	raw, relay := listenUDPPair(t)
	c, err := newUDPConn(raw, relay.LocalAddr(), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fragment := udpPacket(t, "192.0.2.1:53", []byte("fragment"))
	fragment[2] = 1
	relay.WriteTo(fragment, raw.LocalAddr())
	relay.WriteTo(udpPacket(t, "192.0.2.1:53", []byte("whole")), raw.LocalAddr())
	b := make([]byte, 100)
	if n, err := c.Read(b); err != nil || string(b[:n]) != "whole" {
		t.Fatalf("read %q, %v, want whole", b[:n], err)
	}
}

// The addresses a datagram is sent to, by each of the methods that send one.
func TestUDPWriteAddresses(t *testing.T) {
	raw, relay := listenUDPPair(t)
	c, err := newUDPConn(raw, relay.LocalAddr(), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}, nil)
	if err != nil {
		t.Fatal(err)
	}
	relay.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 100)
	for _, target := range []string{"192.0.2.1:53", "[2001:db8::1]:53"} {
		addrPort := netip.MustParseAddrPort(target)
		udp := net.UDPAddrFromAddrPort(addrPort)
		for name, write := range map[string]func() (int, error){
			"WriteTo":            func() (int, error) { return c.WriteTo([]byte("x"), udp) },
			"WriteToUDP":         func() (int, error) { return c.WriteToUDP([]byte("x"), udp) },
			"WriteToUDPAddrPort": func() (int, error) { return c.WriteToUDPAddrPort([]byte("x"), addrPort) },
			"WriteMsgUDP":        func() (int, error) { n, _, err := c.WriteMsgUDP([]byte("x"), nil, udp); return n, err },
			"WriteMsgUDPAddrPort": func() (int, error) {
				n, _, err := c.WriteMsgUDPAddrPort([]byte("x"), nil, addrPort)
				return n, err
			},
		} {
			if n, err := write(); n != 1 || err != nil {
				t.Fatalf("%s wrote %d bytes to %s: %v", name, n, target, err)
			}
			n, _, err := relay.ReadFrom(b)
			if want := udpPacket(t, target, []byte("x")); err != nil || !bytes.Equal(b[:n], want) {
				t.Fatalf("%s to %s sent %q, %v, want %q", name, target, b[:n], err, want)
			}
		}
	}
	name := &address{Name: "example.com", Port: 53}
	if _, err := c.WriteTo([]byte("x"), name); err != nil {
		t.Fatal(err)
	}
	n, _, err := relay.ReadFrom(b)
	if want := udpPacket(t, "example.com:53", []byte("x")); err != nil || !bytes.Equal(b[:n], want) {
		t.Fatalf("sent %q, %v, want %q", b[:n], err, want)
	}
}

// An address that takes no datagram fails its write, in place of having it sent elsewhere.
func TestUDPWriteInvalidAddresses(t *testing.T) {
	raw, relay := listenUDPPair(t)
	c, err := newUDPConn(raw, relay.LocalAddr(), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{-1, 65589} {
		udp := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: port}
		if _, err := c.WriteTo([]byte("x"), udp); err == nil {
			t.Errorf("WriteTo port %d succeeded", port)
		}
		if _, _, err := c.WriteMsgUDP([]byte("x"), nil, udp); err == nil {
			t.Errorf("WriteMsgUDP port %d succeeded", port)
		}
	}
	if _, err := c.WriteToUDPAddrPort([]byte("x"), netip.AddrPort{}); err == nil {
		t.Error("WriteToUDPAddrPort without an address succeeded")
	}
	if _, _, err := c.WriteMsgUDPAddrPort([]byte("x"), nil, netip.AddrPort{}); err == nil {
		t.Error("WriteMsgUDPAddrPort without an address succeeded")
	}
	relay.SetDeadline(time.Now().Add(50 * time.Millisecond))
	if n, _, err := relay.ReadFrom(make([]byte, 100)); err == nil {
		t.Errorf("a datagram of %d bytes was sent", n)
	}
}

// A source without an IP address fails the reads that return one.
func TestUDPReadNamedSource(t *testing.T) {
	raw, relay := listenUDPPair(t)
	c, err := newUDPConn(raw, relay.LocalAddr(), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 100)
	for _, name := range []string{"", "example.com"} {
		packet := append([]byte{0, 0, 0, fqdnAddress, byte(len(name))}, name...)
		packet = append(packet, 0, 53, 'x')
		relay.WriteTo(packet, raw.LocalAddr())
		if _, _, err := c.ReadFromUDPAddrPort(b); err != errNotIPAddress {
			t.Errorf("ReadFromUDPAddrPort of a datagram from %q: %v", name, err)
		}
		relay.WriteTo(packet, raw.LocalAddr())
		if _, _, _, _, err := c.ReadMsgUDPAddrPort(b, nil); err != errNotIPAddress {
			t.Errorf("ReadMsgUDPAddrPort of a datagram from %q: %v", name, err)
		}
	}
}

// strictPacketConn fails the read of a datagram that does not fit.
type strictPacketConn struct{ net.PacketConn }

func (c strictPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	b := make([]byte, 1<<16)
	n, addr, err := c.PacketConn.ReadFrom(b)
	if n > len(p) {
		return 0, addr, io.ErrShortBuffer
	}
	return copy(p, b[:n]), addr, err
}

// addrPortConn has the methods of an AddrPort, and fails those of a net.Addr.
type addrPortConn struct {
	net.PacketConn
	socket *net.UDPConn
}

func (addrPortConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.ErrUnexpectedEOF }
func (addrPortConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, io.ErrUnexpectedEOF }
func (c addrPortConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	return c.socket.ReadFromUDPAddrPort(b)
}
func (c addrPortConn) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.socket.WriteToUDPAddrPort(b, addr)
}

// Datagrams go to and come from an AddrPort over any net.PacketConn, with no allocation where that takes one too.
func TestUDPAddrPort(t *testing.T) {
	raw, relay := listenUDPPair(t)
	target := netip.MustParseAddrPort("192.0.2.1:53")
	want := udpPacket(t, target.String(), []byte("ping"))
	named := append(append([]byte{0, 0, 0, fqdnAddress, 11}, "example.com"...), 0, 53, 'x')
	b := make([]byte, 100)
	relay.SetDeadline(time.Now().Add(5 * time.Second))
	for name, conn := range map[string]net.PacketConn{
		"socket": raw, "net.Addr": strictPacketConn{raw}, "AddrPort": addrPortConn{raw, raw.(*net.UDPConn)},
	} {
		c, err := newUDPConn(conn, relay.LocalAddr(), net.UDPAddrFromAddrPort(target), nil)
		if err != nil {
			t.Fatal(err)
		}
		raw.SetDeadline(time.Now().Add(5 * time.Second))
		if n, err := c.WriteToAddrPort([]byte("ping"), target); n != 4 || err != nil {
			t.Fatalf("%s: wrote %d bytes, %v", name, n, err)
		}
		if n, _, err := relay.ReadFrom(b); err != nil || !bytes.Equal(b[:n], want) {
			t.Fatalf("%s: the relay read %x, %v, want %x", name, b[:n], err, want)
		}
		if _, err := c.WriteToAddrPort(nil, netip.AddrPort{}); err != errMissingAddress {
			t.Errorf("%s: a write to no address fails with %v", name, err)
		}
		relay.WriteTo(want, raw.LocalAddr())
		if n, source, err := c.ReadFromAddrPort(b); err != nil || string(b[:n]) != "ping" || source != target {
			t.Errorf("%s: read %q from %v, %v", name, b[:n], source, err)
		}
		relay.WriteTo(named, raw.LocalAddr())
		if n, source, err := c.ReadFromAddrPort(b); err != nil || string(b[:n]) != "x" || source != (netip.AddrPort{}) {
			t.Errorf("%s: read %q from %v, %v, want no address of a name", name, b[:n], source, err)
		}
		if name == "net.Addr" {
			continue
		}
		full, to := make([]byte, 1<<16), raw.LocalAddr()
		if allocs := testing.AllocsPerRun(100, func() {
			c.WriteToAddrPort(full[:4], target)
			relay.(*net.UDPConn).ReadFromUDPAddrPort(b)
			relay.WriteTo(want, to)
			c.ReadFromAddrPort(full)
		}); allocs != 0 {
			t.Errorf("%s: a write and a read take %v allocations", name, allocs)
		}
	}
}

// A read into a short buffer cuts the datagram off, over any net.PacketConn, and with the same flags whatever was read before.
func TestUDPShortRead(t *testing.T) {
	raw, relay := listenUDPPair(t)
	target := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	packet := udpPacket(t, target.String(), bytes.Repeat([]byte{'x'}, 1000))
	b := make([]byte, 10)
	for name, conn := range map[string]net.PacketConn{"socket": raw, "strict": strictPacketConn{raw}} {
		c, err := newUDPConn(conn, relay.LocalAddr(), target, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw.SetDeadline(time.Now().Add(5 * time.Second))
		relay.WriteTo(packet, raw.LocalAddr())
		if n, err := c.Read(b); n != len(b) || err != nil {
			t.Errorf("%s: read %d bytes, %v, want %d", name, n, err, len(b))
		}
		if conn != net.PacketConn(raw) {
			continue
		}
		relay.WriteTo(packet, raw.LocalAddr())
		if n, _, flags, _, err := c.ReadMsgUDP(b, nil); n != len(b) || flags != 0 || err != nil {
			t.Errorf("%s: read %d bytes, flags %d, %v, want %d and no flags", name, n, flags, err, len(b))
		}
	}
}

// Reads and writes of several goroutines keep their datagrams apart.
func TestUDPConcurrentWrites(t *testing.T) {
	raw, relay := listenUDPPair(t)
	c, err := newUDPConn(raw, relay.LocalAddr(), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const writers, datagrams = 4, 50
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		w := byte(w)
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := bytes.Repeat([]byte{w}, 100+int(w))
			for i := 0; i < datagrams; i++ {
				c.WriteTo(payload, &net.UDPAddr{IP: net.IPv4(192, 0, 2, w), Port: 53})
			}
		}()
	}
	wg.Wait()
	relay.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 1000)
	for i := 0; i < writers*datagrams; i++ {
		n, _, err := relay.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		w := b[7]
		if want := udpPacket(t, fmt.Sprintf("192.0.2.%d:53", w), bytes.Repeat([]byte{w}, 100+int(w))); !bytes.Equal(b[:n], want) {
			t.Fatalf("the relay read %q, want %q", b[:n], want)
		}
	}
}

func BenchmarkUDPRoundTrip(b *testing.B) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer relay.Close()
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer raw.Close()
	target := netip.MustParseAddrPort("192.0.2.1:53")
	c, err := newUDPConn(raw, relay.LocalAddr(), net.UDPAddrFromAddrPort(target), nil)
	if err != nil {
		b.Fatal(err)
	}
	local := raw.LocalAddr().(*net.UDPAddr).AddrPort()
	payload, buf := make([]byte, 1200), make([]byte, 1500)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for i := 0; i < b.N; i++ {
		if _, err := c.WriteToUDPAddrPort(payload, target); err != nil {
			b.Fatal(err)
		}
		n, _, err := relay.ReadFromUDPAddrPort(buf)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := relay.WriteToUDPAddrPort(buf[:n], local); err != nil {
			b.Fatal(err)
		}
		if _, _, err := c.ReadFromUDPAddrPort(buf); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkUDPConn is what an association holds of its own.
func BenchmarkUDPConn(b *testing.B) {
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer raw.Close()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := newUDPConn(raw, raw.LocalAddr(), raw.LocalAddr(), nil); err != nil {
			b.Fatal(err)
		}
	}
}

// scriptedProxy answers a handshake without authentication, and the request with replies.
func scriptedProxy(t *testing.T, replies ...[]byte) (dial func(context.Context, string, string) (net.Conn, error), closed <-chan struct{}) {
	t.Helper()
	near, far := net.Pipe()
	t.Cleanup(func() { far.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.ReadFull(far, make([]byte, 3))
		far.Write([]byte{socks5Version, byte(noAuth)})
		io.ReadFull(far, make([]byte, 3))
		readAddr(far)
		for _, reply := range replies {
			far.Write(reply)
		}
		io.Copy(io.Discard, far)
	}()
	return func(context.Context, string, string) (net.Conn, error) { return near, nil }, done
}

// A name that the proxy resolves is sent to it, and the answers from the IP it resolved to are read.
func TestUDPDialName(t *testing.T) {
	relay, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	reply, err := appendAddrWithStr([]byte{socks5Version, byte(successReply), 0}, relay.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	dial, _ := scriptedProxy(t, reply)
	dialer := &Dialer{ProxyDial: dial}
	conn, err := dialer.Dial("udp", "example.com:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.RemoteAddr().String(); got != "example.com:53" {
		t.Errorf("the remote address is %s", got)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	relay.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("query")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 100)
	n, from, err := relay.ReadFrom(b)
	if want := udpPacket(t, "example.com:53", []byte("query")); err != nil || !bytes.Equal(b[:n], want) {
		t.Fatalf("the relay read %q, %v, want %q", b[:n], err, want)
	}
	for _, source := range []string{"192.0.2.1:54", "example.org:53", "192.0.2.1:53", "Example.com:53"} {
		relay.WriteTo(udpPacket(t, source, []byte(source)), from)
	}
	for _, want := range []string{"192.0.2.1:53", "Example.com:53"} {
		if n, err := conn.Read(b); err != nil || string(b[:n]) != want {
			t.Fatalf("read %q, %v, want %q", b[:n], err, want)
		}
	}
}

// Telling whether a datagram is from the target, for each Read, allocates nothing.
func TestUDPTargetAllocations(t *testing.T) {
	raw, relay := listenUDPPair(t)
	c, err := newUDPConn(raw, relay.LocalAddr(), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, name := netip.MustParseAddrPort("192.0.2.1:53"), ""
	if allocs := testing.AllocsPerRun(100, func() {
		if !c.isTarget(source, name) {
			t.Error("the target is not taken for itself")
		}
	}); allocs != 0 {
		t.Errorf("telling the target takes %v allocations", allocs)
	}
}

// A proxy that refuses may close the conn after the code of its reply.
func TestDialRefusedInShort(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			io.ReadFull(far, make([]byte, 3))
			far.Write([]byte{socks5Version, byte(noAuth)})
			io.ReadFull(far, make([]byte, 3))
			readAddr(far)
			far.Write([]byte{socks5Version, byte(hostUnreachable)})
		}()
		dialer := &Dialer{ProxyDial: func(context.Context, string, string) (net.Conn, error) { return near, nil }}
		conn, err := dialer.Dial(network, "192.0.2.1:80")
		if err == nil {
			conn.Close()
			t.Fatalf("the dial of %s succeeds", network)
		}
		if want := hostUnreachable.String(); !strings.Contains(err.Error(), want) {
			t.Errorf("the dial of %s fails with %q, want %q in it", network, err, want)
		}
	}
}

// An Accept that waits for its connection ends with its context, and leaves no conn open when it fails.
func TestAcceptEnds(t *testing.T) {
	first := []byte{socks5Version, byte(successReply), 0, ipv4Address, 0, 0, 0, 0, 0, 80}
	failure := []byte{socks5Version, byte(hostUnreachable), 0}
	for name, scenario := range map[string]struct {
		replies [][]byte
		ctx     func() (context.Context, context.CancelFunc)
		want    error
	}{
		"canceled": {[][]byte{first}, func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(50*time.Millisecond, cancel)
			return ctx, cancel
		}, context.Canceled},
		"past deadline": {[][]byte{first}, func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 50*time.Millisecond)
		}, os.ErrDeadlineExceeded},
		"refused": {[][]byte{first, failure}, func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			dial, closed := scriptedProxy(t, scenario.replies...)
			ctx, cancel := scenario.ctx()
			defer cancel()
			dialer := &Dialer{ProxyDial: dial}
			listener, err := dialer.Listen(ctx, "tcp", "192.0.2.1:80")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := listener.Accept()
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || scenario.want != nil && !errors.Is(err, scenario.want) {
					t.Fatalf("Accept fails with %v, want %v", err, scenario.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Accept goes on")
			}
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("the conn to the proxy stays open")
			}
		})
	}
}

// BenchmarkUDPReadWrite is a round trip through the methods of net.Conn.
func BenchmarkUDPReadWrite(b *testing.B) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer relay.Close()
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer raw.Close()
	c, err := newUDPConn(raw, relay.LocalAddr(), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}, nil)
	if err != nil {
		b.Fatal(err)
	}
	local := raw.LocalAddr().(*net.UDPAddr).AddrPort()
	payload, buf := make([]byte, 1200), make([]byte, 1500)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for i := 0; i < b.N; i++ {
		if _, err := c.Write(payload); err != nil {
			b.Fatal(err)
		}
		n, _, err := relay.ReadFromUDPAddrPort(buf)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := relay.WriteToUDPAddrPort(buf[:n], local); err != nil {
			b.Fatal(err)
		}
		if _, err := c.Read(buf); err != nil {
			b.Fatal(err)
		}
	}
}
