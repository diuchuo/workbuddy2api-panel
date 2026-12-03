package proxypool

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBridgePasswordStaysWithOriginalIdentity(t *testing.T) {
	m, err := New("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	id := addProxy(t, m, "turns://proxy:old-password@relay.example?sni=cert.example")
	for _, raw := range []string{
		"turn://proxy@relay.example",
		"turns://proxy@different.example?sni=cert.example",
		"turns://different@relay.example?sni=cert.example",
		"turns://proxy@relay.example?sni=different.example",
	} {
		if err := m.Update(id, Input{URL: raw}); err == nil {
			t.Fatalf("changed credential scope was accepted: %s", raw)
		}
	}
	if err := m.Update(id, Input{URL: m.Snapshot().Proxies[0].URL, Name: "Renamed"}); err != nil {
		t.Fatal(err)
	}
	u, err := parseURL(m.data.Nodes[0].URL)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := u.User.Password(); got != "old-password" {
		t.Fatal("editing the same node cleared its password")
	}
	if err := m.Update(id, Input{URL: "turn://proxy@different.example", Password: "new-password"}); err != nil {
		t.Fatal(err)
	}
	u, _ = parseURL(m.data.Nodes[0].URL)
	if got, _ := u.User.Password(); got != "new-password" {
		t.Fatal("new endpoint did not receive its explicitly supplied password")
	}
}

func TestBridgeHealthChangesPreserveRoute(t *testing.T) {
	m, err := New("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	id := addProxy(t, m, "sstp://fixture:password@vpn.example")
	tr, err := m.transportLocked(m.data.Nodes[0], "")
	if err != nil {
		t.Fatal(err)
	}
	route := m.bridges[id]
	m.health[id] = health{status: "healthy"}
	settings := DefaultSettings()
	settings.IntervalSeconds++
	if err := m.Configure(settings); err != nil {
		t.Fatal(err)
	}
	if m.bridges[id] != route || m.transports[id] != tr || m.Snapshot().Proxies[0].Status != "healthy" {
		t.Fatal("changing the health schedule disrupted the active route")
	}
	settings.URL = "https://health.example/"
	if err := m.Configure(settings); err != nil {
		t.Fatal(err)
	}
	if m.bridges[id] != route || m.transports[id] != tr || m.Snapshot().Proxies[0].Status != "pending" {
		t.Fatal("changing the health target should reset only the health verdict")
	}
}

func TestDisabledBridgeProbesUseAnUncachedTransport(t *testing.T) {
	m, err := New("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	id := addProxy(t, m, "turn://relay.example")
	off := false
	if err := m.Update(id, Input{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	m.CheckEnabled(t.Context())
	if !m.health[id].attemptedAt.IsZero() {
		t.Fatal("startup warmup attempted a disabled node")
	}
	tr, cleanup, err := m.probeTransportLocked(m.data.Nodes[0])
	if err != nil || cleanup == nil {
		t.Fatalf("disabled node did not get a temporary transport: %v", err)
	}
	cleanup()
	_, err = tr.DialContext(t.Context(), "tcp", "example.com:80")
	if !errors.Is(err, bridgeError("proxy bridge route changed")) || m.bridges[id] != nil || m.transports[id] != nil {
		t.Fatalf("disabled probe route survived cleanup: %v", err)
	}
}

func TestBridgeBusyLeavesHealthAndSchedulesRetry(t *testing.T) {
	m, err := New("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	id := addProxy(t, m, "turn://relay.example")
	if _, err := m.transportLocked(m.data.Nodes[0], ""); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var req map[string]any
			conn.SetDeadline(time.Now().Add(time.Second))
			if json.NewDecoder(conn).Decode(&req) == nil {
				_ = json.NewEncoder(conn).Encode(map[string]string{"status": "busy"})
			}
			conn.Close()
		}
	}()
	p := &bridgeProcess{
		stop: func() {}, ready: make(chan struct{}), done: make(chan struct{}),
		dial: bridgeIPCDialer{addr: ln.Addr().String(), token: "fixture", dialer: m.dialer},
	}
	close(p.ready)
	m.bridges[id].process = p
	m.health[id] = health{status: "healthy", failures: DefaultSettings().FailureThreshold - 1}
	if err := m.Probe(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	h := m.health[id]
	if h.lastError != errBridgeBusy.Error() || h.status != "healthy" ||
		h.failures != DefaultSettings().FailureThreshold-1 || !h.retryAt.After(time.Now()) {
		t.Fatalf("busy bridge changed health instead of deferring the probe: %+v", h)
	}
}

func TestBridgeClashOptionsAreValidated(t *testing.T) {
	m, err := New("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	rows, err := m.Import(strings.Join([]string{
		"proxies:",
		"  - {type: turn, server: relay.example, port: 3478, transport: udp}",
		"  - {type: sstp, server: '[::1]', username: user, password: fixture, mtu: 1200, sni: cert.example}",
		"  - {type: turn, server: secure.example, tls: true, servername: tls.example, transport: tcp}",
		"  - {type: turns, server: relay.example, tls: false}",
		"  - {type: sstp, server: vpn.example, sni: one, servername: two}",
		"  - {type: turn, server: relay.example, other: value}",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	statuses := []string{"invalid", "added", "added", "invalid", "invalid", "invalid"}
	if len(rows) != len(statuses) {
		t.Fatalf("got %d results", len(rows))
	}
	for i, want := range statuses {
		if rows[i].Status != want {
			t.Fatalf("row %d: %+v, want %s", i, rows[i], want)
		}
	}
	nodes := m.Snapshot().Proxies
	if nodes[0].URL != "sstp://user@[::1]:443?mtu=1200&sni=cert.example" ||
		nodes[1].URL != "turns://secure.example:5349?sni=tls.example" {
		t.Fatalf("bridge options were lost: %+v", nodes)
	}
}
