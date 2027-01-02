// homeguard-link joins the person's own Tailscale network as one device and passes connections on to the HomeGuard phone page on this
// computer. It opens nothing on the router and forwards one port only. Encryption of the page itself stays between phone and HomeGuard.
// The first line on stdin is the key to the saved state (see store.go). After that it reports its state as one JSON line on stdout, takes
// "logout" on stdin, and stops when HomeGuard stops (stdin closes).
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/tsnet"
)

type report struct {
	State  string   `json:"state"`
	URL    string   `json:"url,omitempty"`
	IP     string   `json:"ip,omitempty"`
	User   string   `json:"user,omitempty"`
	Phones []string `json:"phones,omitempty"`
	Error  string   `json:"error,omitempty"`
	UDP    []uint16 `json:"udp,omitempty"`
}

// lines writes one JSON value per line, from several places at once.
type lines struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lines) write(b []byte) { l.mu.Lock(); defer l.mu.Unlock(); l.w.Write(append(b, '\n')) }

func (l lines) Encode(v any) {
	if b, err := json.Marshal(v); err == nil {
		l.write(b)
	}
}

func pass(c net.Conn, to string) {
	defer c.Close()
	d, err := net.DialTimeout("tcp", to, 5*time.Second)
	if err != nil {
		return
	}
	defer d.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(d, c); done <- struct{}{} }()
	go func() { io.Copy(c, d); done <- struct{}{} }()
	<-done
}

// Set before anything of Tailscale starts: no activity logs are sent to it, and the router is never asked for an open port (UPnP, NAT-PMP,
// PCP). Without one, the link connects through the connections it makes itself, or through Tailscale's relays.
func quietSettings() {
	envknob.SetNoLogsNoSupport()
	envknob.Setenv("TS_DISABLE_PORTMAPPER", "1")
}

func main() {
	dir := flag.String("dir", "", "where this device's key is kept")
	name := flag.String("name", "homeguard", "device name")
	port := flag.Int("port", 47801, "port to pass on")
	control := flag.String("control", "", "other control server")
	flag.Parse()
	quietSettings()
	log.SetOutput(io.Discard)
	out := lines{&sync.Mutex{}, os.Stdout}
	watchDials(func(s socket) { out.Encode(map[string]socket{"socket": s}) })
	fail := func(err error) { out.Encode(report{State: "Error", Error: err.Error()}); os.Exit(1) }
	if *dir == "" {
		os.Exit(2)
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		fail(err)
	}
	in := bufio.NewScanner(os.Stdin)
	in.Scan()
	key, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(in.Text()))
	store, err := openStore(*dir, key)
	if err != nil {
		fail(err)
	}
	quiet := func(string, ...any) {}
	s := &tsnet.Server{Dir: *dir, Store: store, Hostname: *name, ControlURL: *control, Logf: quiet, UserLogf: quiet}
	if err := s.Start(); err != nil {
		fail(err)
	}
	lc, err := s.LocalClient()
	if err != nil {
		fail(err)
	}
	ctx := context.Background()
	var closing atomic.Bool
	go func() {
		for in.Scan() {
			if in.Text() == "logout" {
				t, stop := context.WithTimeout(ctx, 8*time.Second)
				if err := lc.Logout(t); err != nil {
					stop()
					fail(err)
				}
				stop()
				out.Encode(report{State: "LoggedOut"})
				break
			}
		}
		closing.Store(true)
		time.AfterFunc(4*time.Second, func() { os.Exit(0) }) // never outlive HomeGuard, even if closing hangs
		s.Close()
		os.Exit(0)
	}()
	ln, err := s.Listen("tcp", ":"+strconv.Itoa(*port))
	if err != nil {
		fail(err)
	}
	go func() {
		slots := make(chan struct{}, 40)
		for {
			c, err := ln.Accept()
			if err != nil {
				if closing.Load() {
					return
				}
				fail(err)
			}
			select {
			case slots <- struct{}{}:
				go func() { pass(c, net.JoinHostPort("127.0.0.1", strconv.Itoa(*port))); <-slots }()
			default:
				c.Close()
			}
		}
	}()
	last := ""
	asked := time.Time{}
	for ; ; time.Sleep(time.Second) {
		st, err := lc.Status(ctx)
		if err != nil {
			continue
		}
		r := report{State: st.BackendState, URL: st.AuthURL, UDP: udpPorts()}
		if r.State == "NeedsLogin" && r.URL == "" && time.Since(asked) > 30*time.Second {
			asked = time.Now()
			lc.StartLoginInteractive(ctx)
		}
		if r.State == "Running" {
			r.URL = ""
			for _, ip := range st.TailscaleIPs {
				if ip.Is4() {
					r.IP = ip.String()
				}
			}
			if st.Self != nil {
				r.User = st.User[st.Self.UserID].LoginName
			}
			for _, p := range st.Peer {
				if p.Online && (p.OS == "iOS" || p.OS == "android") {
					r.Phones = append(r.Phones, p.HostName)
				}
			}
			sort.Strings(r.Phones)
		}
		b, _ := json.Marshal(r)
		if string(b) != last {
			last = string(b)
			out.write(b)
		}
	}
}
