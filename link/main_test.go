package main

import (
	"context"
	"errors"
	"net"
	"testing"

	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/portmapper"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
)

// Tailscale's own port mapper must refuse to work, whatever an update of the library calls its setting.
func TestRouterIsNeverAsked(t *testing.T) {
	quietSettings()
	bus := eventbus.New()
	defer bus.Close()
	c := portmapper.NewClient(portmapper.Config{EventBus: bus, NetMon: netmon.NewStatic()})
	defer c.Close()
	if _, err := c.Probe(context.Background()); !errors.Is(err, portmapper.ErrPortMappingDisabled) {
		t.Fatal("the port mapper is not off:", err)
	}
}

// Without these, HomeGuard could not tell this helper's traffic from that of other programs.
func TestConnectionsAreReported(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var got []socket
	before := wrapDialer
	defer func() { wrapDialer = before }()
	watchDials(func(s socket) { got = append(got, s) })
	c, err := netns.NewDialer(logger.Discard, netmon.NewStatic()).DialContext(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	here := c.LocalAddr().(*net.TCPAddr).Port
	c.Close()
	c.Close()
	if len(got) != 2 || got[0].Port != uint16(here) || got[0].Remote != l.Addr().String() || got[1] != (socket{ID: got[0].ID, Closed: true}) {
		t.Fatal(got)
	}
}

func TestUDPPortIsKnown(t *testing.T) {
	quietSettings()
	s := &tsnet.Server{Dir: t.TempDir(), Store: new(mem.Store), Ephemeral: true, ControlURL: "http://127.0.0.1:9", Logf: logger.Discard, UserLogf: logger.Discard}
	defer s.Close()
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	ports := udpPorts()
	m := inside.MagicSock.Get()
	if len(ports) == 0 || ports[0] != m.LocalPort() {
		t.Fatal("ports", ports, "wanted", m.LocalPort())
	}
	// It is the one really in use: nobody else can have it.
	if c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(ports[0])}); err == nil {
		c.Close()
		t.Fatal("the port was free")
	}
}
