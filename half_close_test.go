package socks5

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// TestBindHalfClose checks that a connection accepted through BIND can end
// what it sends and still read what its peer answers to that.
func TestBindHalfClose(t *testing.T) {
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	bound := make(chan string, 1)
	server := NewServer()
	server.ProxyListenBind = func(ctx context.Context, network, _ string) (net.Listener, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			bound <- l.Addr().String()
		}
		return l, err
	}
	go server.Serve(proxy)

	dialer, err := NewDialer("socks5://" + proxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := dialer.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	got := make(chan string, 1)
	go func() {
		peer, err := net.Dial("tcp", <-bound)
		if err != nil {
			got <- err.Error()
			return
		}
		defer peer.Close()
		peer.SetDeadline(time.Now().Add(5 * time.Second))
		request, _ := io.ReadAll(peer)
		got <- string(request)
		peer.Write([]byte("reply"))
	}()

	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("%T has no CloseWrite", conn)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if request := <-got; request != "request" {
		t.Fatalf("the peer read %q, want request", request)
	}
	if reply, err := io.ReadAll(conn); err != nil || string(reply) != "reply" {
		t.Fatalf("read %q, %v after the half-close, want reply", reply, err)
	}
}
