package main

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"unsafe"

	"tailscale.com/ipn/ipnext"
	"tailscale.com/net/netns"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/magicsock"
)

// HomeGuard's intrusion detection sees this helper's traffic like any other. So that HomeGuard can tell it apart for certain, the helper reports
// the connections it opens itself: for TCP both ends of each one, for UDP the local ports of Tailscale's socket. Nothing else is reported, and
// connections opened in another way simply show up in HomeGuard as normal alerts.
type socket struct {
	ID     int64  `json:"id"`
	Port   uint16 `json:"port,omitempty"`   // on this computer
	Remote string `json:"remote,omitempty"` // address and port of the other side
	Closed bool   `json:"closed,omitempty"`
}

//go:linkname wrapDialer tailscale.com/net/netns.wrapDialer
var wrapDialer func(netns.Dialer) netns.Dialer

type watched struct {
	netns.Dialer
	tell func(socket)
	next func() int64
}

type conn struct {
	net.Conn
	once sync.Once
	end  func()
}

func (c *conn) Close() error {
	c.once.Do(c.end)
	return c.Conn.Close()
}

func (w watched) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := w.Dialer.DialContext(ctx, network, address)
	if err != nil || !strings.HasPrefix(network, "tcp") {
		return c, err
	}
	here, ok1 := c.LocalAddr().(*net.TCPAddr)
	there, ok2 := c.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return c, err
	}
	id := w.next()
	to := there.AddrPort()
	w.tell(socket{ID: id, Port: uint16(here.Port), Remote: netip.AddrPortFrom(to.Addr().Unmap().WithZone(""), to.Port()).String()})
	return &conn{Conn: c, end: func() { w.tell(socket{ID: id, Closed: true}) }}, nil
}

func (w watched) Dial(network, address string) (net.Conn, error) {
	return w.DialContext(context.Background(), network, address)
}

// watchDials reports every TCP connection that Tailscale's library opens. Call it before the library starts.
func watchDials(tell func(socket)) {
	var mu sync.Mutex
	var n int64
	next := func() int64 { mu.Lock(); defer mu.Unlock(); n++; return n }
	before := wrapDialer
	wrapDialer = func(d netns.Dialer) netns.Dialer {
		if before != nil {
			d = before(d)
		}
		return watched{d, tell, next}
	}
}

// The library keeps its UDP socket to itself. An extension is its own way to reach it.
var inside *tsd.System

type peek struct{}

func (peek) Name() string           { return "homeguard" }
func (peek) Init(ipnext.Host) error { return nil }
func (peek) Shutdown() error        { return nil }

func init() {
	ipnext.RegisterExtension("homeguard", func(_ logger.Logf, b ipnext.SafeBackend) (ipnext.Extension, error) {
		inside = b.Sys()
		return peek{}, nil
	})
}

// udpPorts gives the local UDP ports in use, for IPv4 and IPv6. An update of the library that moves these fields gives none, and a test fails.
func udpPorts() (ports []uint16) {
	defer func() { recover() }()
	if inside == nil {
		return nil
	}
	m, ok := inside.MagicSock.GetOK()
	if !ok {
		return nil
	}
	for _, name := range []string{"pconn4", "pconn6"} {
		f := reflect.ValueOf(m).Elem().FieldByName(name)
		if !f.IsValid() || f.Type() != reflect.TypeOf(magicsock.RebindingUDPConn{}) {
			continue
		}
		c := (*magicsock.RebindingUDPConn)(unsafe.Pointer(f.UnsafeAddr()))
		if p := c.Port(); p != 0 {
			ports = append(ports, p)
		}
	}
	return ports
}
