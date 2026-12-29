package socks5

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// keptPool is a BytesPool that keeps what is returned to it.
type keptPool struct {
	mu       sync.Mutex
	returned []*byte
}

func (p *keptPool) Get() []byte { return make([]byte, 32*1024) }

func (p *keptPool) Put(buf []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.returned = append(p.returned, &buf[0])
}

func (p *keptPool) has(buf *byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, b := range p.returned {
		if b == buf {
			return true
		}
	}
	return false
}

// lateConn is a target whose Read outlasts its Close, as one that waits for
// another goroutine does. It hides the CloseWrite and the ReadFrom of the
// connection.
type lateConn struct {
	net.Conn
	reading chan *byte
	closed  chan struct{}
	once    sync.Once
	release chan struct{}
}

func (c *lateConn) Read(b []byte) (int, error) {
	c.reading <- &b[0]
	<-c.release
	return 0, io.EOF
}

func (c *lateConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestBufferOutlastsTunnel checks that a buffer goes back to the pool only
// once its direction is done with it, not as the tunnel ends: another
// connection could get it while it is still read into.
func TestBufferOutlastsTunnel(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	far, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	target := &lateConn{Conn: far, reading: make(chan *byte, 1), closed: make(chan struct{}), release: make(chan struct{})}
	pool := &keptPool{}
	server := NewServer()
	server.BytesPool = pool
	server.ProxyDial = func(context.Context, string, string) (net.Conn, error) { return target, nil }
	client, side := net.Pipe()
	go server.ServeConn(side)
	dialer, err := NewDialer("socks5://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	dialer.ProxyDial = func(context.Context, string, string) (net.Conn, error) { return client, nil }
	conn, err := dialer.Dial("tcp", "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}

	var buf *byte
	select {
	case buf = <-target.reading:
	case <-time.After(5 * time.Second):
		t.Fatal("the target is not read")
	}
	conn.Close()
	select {
	case <-target.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the target is not closed after the client is gone")
	}
	// Gives the server the time to return.
	time.Sleep(100 * time.Millisecond)
	if pool.has(buf) {
		t.Error("the buffer was returned to the pool while it is still read into")
	}
	close(target.release)
	for deadline := time.Now().Add(5 * time.Second); !pool.has(buf); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the buffer was not returned to the pool after the read")
		}
	}
}
