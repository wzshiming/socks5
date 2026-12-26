package socks5

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

type clientKey struct{}

// TestConnContext checks that the dials and listens for a connection get the context ConnContext made for it.
func TestConnContext(t *testing.T) {
	clients := make(chan any, 1)
	server := NewServer()
	server.Context = context.Background()
	server.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		return context.WithValue(ctx, clientKey{}, conn.RemoteAddr().String())
	}
	refused := errors.New("refused by test")
	server.ProxyDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		clients <- ctx.Value(clientKey{})
		return nil, refused
	}
	server.ProxyListenBind = func(ctx context.Context, _, _ string) (net.Listener, error) {
		clients <- ctx.Value(clientKey{})
		return nil, refused
	}
	server.ProxyOutgoingListenPacket = func(ctx context.Context, _, _ string) (net.PacketConn, error) {
		clients <- ctx.Value(clientKey{})
		return nil, refused
	}
	address := serveTest(t, server)
	for name, request := range map[string]string{
		"connect":   "\x05\x01\x00\x05\x01\x00\x01\xc0\x00\x02\x01\x00\x50",
		"bind":      "\x05\x01\x00\x05\x02\x00\x01\xc0\x00\x02\x01\x00\x50",
		"associate": "\x05\x01\x00\x05\x03\x00\x01\xc0\x00\x02\x01\x00\x50",
	} {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < 2; i++ {
				conn := dialTest(t, address)
				if _, err := io.WriteString(conn, request); err != nil {
					t.Fatal(err)
				}
				select {
				case got := <-clients:
					if got != conn.LocalAddr().String() {
						t.Errorf("client = %v, want %v", got, conn.LocalAddr())
					}
				case <-time.After(5 * time.Second):
					t.Fatal("nothing was asked for")
				}
			}
		})
	}
}

func serveTest(t *testing.T, server *Server) (address string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go server.Serve(listener)
	return listener.Addr().String()
}

func dialTest(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

// TestBindAgain checks that an address is listened on anew once the listener kept for reuse is gone.
func TestBindAgain(t *testing.T) {
	server := NewServer()
	server.ListenBindReuseTimeout = 10 * time.Millisecond
	server.ListenBindAcceptTimeout = 50 * time.Millisecond
	address := serveTest(t, server)
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	for i := 0; i < 2; i++ {
		bindTest(t, address, port, true)
		// The listener kept for the next request ends with nobody connecting.
		time.Sleep(200 * time.Millisecond)
	}
}

// TestBindAnyPort checks that clients asking for any port get a listener each.
func TestBindAnyPort(t *testing.T) {
	address := serveTest(t, NewServer())
	if first, second := bindTest(t, address, 0, false), bindTest(t, address, 0, false); first == second {
		t.Errorf("two clients were given port %d", first)
	}
}

// bindTest asks for a listener at port and returns the one it is at, to which it connects if connect.
func bindTest(t *testing.T, address string, port int, connect bool) int {
	t.Helper()
	conn := dialTest(t, address)
	if _, err := conn.Write([]byte{5, 1, 0, 5, 2, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2+10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if reply[3] != byte(successReply) {
		t.Fatalf("BIND refused with %d", reply[3])
	}
	port = int(reply[10])<<8 | int(reply[11])
	if !connect {
		return port
	}
	peer := dialTest(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if _, err := io.ReadFull(conn, reply[:10]); err != nil {
		t.Fatal(err)
	}
	if reply[1] != byte(successReply) {
		t.Fatalf("BIND ended with %d", reply[1])
	}
	peer.Close()
	return port
}

// TestAssociateRefused checks that a client is told of no association if there is no socket to its targets.
func TestAssociateRefused(t *testing.T) {
	server := NewServer()
	server.ProxyOutgoingListenPacket = func(context.Context, string, string) (net.PacketConn, error) {
		return nil, errors.New("refused by test")
	}
	conn := dialTest(t, serveTest(t, server))
	if _, err := io.WriteString(conn, "\x05\x01\x00\x05\x03\x00\x01\x7f\x00\x00\x01\x00\x00"); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 12)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if reply[3] == byte(successReply) {
		t.Error("ASSOCIATE succeeded")
	}
}

// TestConnContextNil checks that a nil context of ConnContext is as if there were no ConnContext.
func TestConnContextNil(t *testing.T) {
	server := NewServer()
	server.Context = context.WithValue(context.Background(), clientKey{}, "server")
	server.ConnContext = func(context.Context, net.Conn) context.Context { return nil }
	if got := server.connContext(nil); got != server.Context {
		t.Errorf("connContext() = %v, want the Context of the server", got)
	}
}
