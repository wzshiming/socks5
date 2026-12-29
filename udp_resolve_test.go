package socks5

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

type sentDatagram struct{ payload, target string }

// sentConn is a net.PacketConn that tells what is written to it.
type sentConn struct {
	net.PacketConn
	sent chan sentDatagram
}

func (c sentConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.sent <- sentDatagram{string(p), addr.String()}
	return len(p), nil
}

func (c sentConn) expect(t *testing.T, payload, target string) {
	t.Helper()
	select {
	case got := <-c.sent:
		if got != (sentDatagram{payload, target}) {
			t.Fatalf("sent %v, want %q to %s", got, payload, target)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%q was not sent", payload)
	}
}

func TestUDPForwarderResolvesAside(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	lookups := map[string]int{}
	conn := sentConn{sent: make(chan sentDatagram, 2*maxUDPQueued)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := newUDPForwarder(ctx, conn, nil)
	f.lookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		mu.Lock()
		lookups[host]++
		mu.Unlock()
		if host == "bad" {
			return nil, errors.New("no such host")
		}
		<-release
		return []net.IPAddr{{IP: net.IPv4(10, 0, 0, 1)}}, nil
	}
	send := func(payload string, target *address) {
		t.Helper()
		buf := []byte(payload)
		if err := f.forward(buf, target); err != nil {
			t.Fatal(err)
		}
		// The buffer is reused for the next datagram.
		for i := range buf {
			buf[i] = '-'
		}
	}

	slow := &address{Name: "slow", Port: 53}
	for i := 0; i < maxUDPQueued+5; i++ {
		send(fmt.Sprint("slow ", i), slow)
	}
	send("fast", &address{IP: net.IPv4(10, 0, 0, 2), Port: 80})
	conn.expect(t, "fast", "10.0.0.2:80")
	close(release)
	// In order, without those past the bound.
	for i := 0; i < maxUDPQueued; i++ {
		conn.expect(t, fmt.Sprint("slow ", i), "10.0.0.1:53")
	}
	send("again", &address{Name: "slow", Port: 54})
	conn.expect(t, "again", "10.0.0.1:54")

	resolved := func(host string, times int) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			mu.Lock()
			got := lookups[host]
			mu.Unlock()
			f.mu.Lock()
			name := f.names[host]
			idle := (name == nil || !name.resolving) && f.queued == 0
			f.mu.Unlock()
			if got == times && idle {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s was looked up %d times, idle=%v, want %d", host, got, idle, times)
			}
		}
	}
	resolved("slow", 1)

	// One that fails is looked up again.
	send("lost", &address{Name: "bad", Port: 53})
	resolved("bad", 1)
	send("lost", &address{Name: "bad", Port: 53})
	resolved("bad", 2)

	// So is one whose address is old.
	f.mu.Lock()
	f.names["slow"].expires = time.Now().Add(-time.Second)
	f.mu.Unlock()
	send("late", slow)
	conn.expect(t, "late", "10.0.0.1:53")
	resolved("slow", 2)
}
