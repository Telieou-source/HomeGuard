package main

import (
	"context"
	"errors"
	"testing"

	"tailscale.com/net/netmon"
	"tailscale.com/net/portmapper"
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
