package socks5

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	// udpNameTTL is how long the address of a domain name is reused, as a
	// lookup does not tell for how long it holds.
	udpNameTTL = 30 * time.Second
	// maxUDPNames bounds the domain names an association remembers.
	maxUDPNames = 256
	// maxUDPQueued bounds the datagrams of an association that wait for the
	// address of their domain name. More are dropped.
	maxUDPQueued = 64
)

// udpForwarder sends the datagrams of an association to their targets. It
// resolves domain names aside, so that a slow one delays its own datagrams alone,
// which are still sent in their order.
type udpForwarder struct {
	ctx    context.Context
	conn   net.PacketConn
	logger Logger
	lookup func(ctx context.Context, host string) ([]net.IPAddr, error)

	mu     sync.Mutex
	names  map[string]*udpName
	queued int
}

// udpName is what is known of a domain name.
type udpName struct {
	ip      net.IP
	expires time.Time
	// resolving tells that a goroutine looks the name up and sends queue.
	resolving bool
	queue     []udpDatagram
}

type udpDatagram struct {
	payload []byte
	port    int
}

// newUDPForwarder returns a udpForwarder that writes to conn until ctx is done.
func newUDPForwarder(ctx context.Context, conn net.PacketConn, logger Logger) *udpForwarder {
	return &udpForwarder{
		ctx:    ctx,
		conn:   conn,
		logger: logger,
		lookup: net.DefaultResolver.LookupIPAddr,
		names:  map[string]*udpName{},
	}
}

// forward sends payload, which is the caller's again once it returned, to
// target. Its error is one of the connection.
func (f *udpForwarder) forward(payload []byte, target *address) error {
	if target.IP != nil {
		return f.send(payload, target.IP, target.Port)
	}
	if target.Name == "" {
		f.log(fmt.Errorf("no valid address in UDP packet"))
		return nil
	}

	f.mu.Lock()
	name := f.names[target.Name]
	if name != nil && !name.resolving && time.Now().Before(name.expires) {
		ip := name.ip
		f.mu.Unlock()
		return f.send(payload, ip, target.Port)
	}
	if name == nil && len(f.names) >= maxUDPNames {
		f.forgetExpired()
	}
	if f.queued >= maxUDPQueued || name == nil && len(f.names) >= maxUDPNames {
		f.mu.Unlock()
		f.log(fmt.Errorf("dropping packet to %s: too many wait to be resolved", target.Name))
		return nil
	}
	if name == nil {
		name = &udpName{}
		f.names[target.Name] = name
	}
	f.queued++
	name.queue = append(name.queue, udpDatagram{payload: append([]byte(nil), payload...), port: target.Port})
	if !name.resolving {
		name.resolving = true
		go f.resolve(target.Name, name)
	}
	f.mu.Unlock()
	return nil
}

// forgetExpired makes room for other names. f.mu is held.
func (f *udpForwarder) forgetExpired() {
	now := time.Now()
	for host, name := range f.names {
		if !name.resolving && now.After(name.expires) {
			delete(f.names, host)
		}
	}
}

// resolve looks host up and sends the datagrams that wait for it, those that
// come meanwhile too.
func (f *udpForwarder) resolve(host string, name *udpName) {
	ips, err := f.lookup(f.ctx, host)
	if err == nil && len(ips) == 0 {
		err = fmt.Errorf("no IP addresses found")
	}
	if err != nil {
		f.mu.Lock()
		f.queued -= len(name.queue)
		delete(f.names, host)
		f.mu.Unlock()
		f.log(fmt.Errorf("failed to resolve %s: %w", host, err))
		return
	}
	ip := ips[0].IP
	f.log(fmt.Sprintf("Resolved %s to %v", host, ip))
	for {
		f.mu.Lock()
		queue := name.queue
		name.queue = nil
		f.queued -= len(queue)
		if len(queue) == 0 {
			name.ip, name.expires, name.resolving = ip, time.Now().Add(udpNameTTL), false
			f.mu.Unlock()
			return
		}
		f.mu.Unlock()
		for _, datagram := range queue {
			if err := f.send(datagram.payload, ip, datagram.port); err != nil {
				f.log(err)
			}
		}
	}
}

func (f *udpForwarder) send(payload []byte, ip net.IP, port int) error {
	_, err := f.conn.WriteTo(payload, &net.UDPAddr{IP: ip, Port: port})
	return err
}

func (f *udpForwarder) log(v interface{}) {
	// What fails once the association ended is of no interest.
	if f.logger != nil && f.ctx.Err() == nil {
		f.logger.Println(v)
	}
}
