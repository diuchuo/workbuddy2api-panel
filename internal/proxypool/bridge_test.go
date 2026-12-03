package proxypool

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestBridgeImportEditAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy-pool.json")
	m, err := New(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	lines := strings.Join([]string{
		"turn:RELAY.example?transport=tcp&username=node&password=p%40ss#TURN relay",
		"turn://node:p%40ss@relay.example:3478",
		"turns://[::1]",
		"sstp://vpn:p%40ss@vpn.example?mtu=1280&sni=certificate.example",
		"sstp://vpn.example",
		"turn://relay.example?transport=udp",
		"turns://relay.example?sni=first&sni=second",
		"turn://node@relay.example",
		"sstp://vpn:p%40ss@vpn.example?mtu=9000",
		"turn://user:pass@relay.example?username=other&password=OTHER_SECRET",
	}, "\n")
	results, err := m.Import(lines)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"added", "duplicate", "added", "added", "invalid", "invalid", "invalid", "invalid", "invalid", "invalid"}
	for i, status := range want {
		if results[i].Status != status {
			t.Fatalf("line %d = %+v, want %s", i+1, results[i], status)
		}
	}
	snapshot := m.Snapshot()
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"p%40ss", "p@ss", "OTHER_SECRET", "password="} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("snapshot exposes a secret or credential query")
		}
	}
	if got := snapshot.Proxies[0]; got.Name != "TURN relay" || got.URL != "turn://node@relay.example:3478" || !got.PasswordSet {
		t.Fatalf("unexpected TURN snapshot: %+v", got)
	}
	if got := snapshot.Proxies[1].URL; got != "turns://[::1]:5349" {
		t.Fatalf("TURNS URL = %q", got)
	}
	vpn := snapshot.Proxies[2]
	if vpn.URL != "sstp://vpn@vpn.example:443?mtu=1280&sni=certificate.example" || !vpn.PasswordSet {
		t.Fatalf("unexpected SSTP snapshot: %+v", vpn)
	}
	if err := m.Update(vpn.ID, Input{URL: vpn.URL, Name: "Renamed"}); err != nil {
		t.Fatal(err)
	}
	if got := m.Update(vpn.ID, Input{URL: "sstp://vpn.example"}); got == nil {
		t.Fatal("removing SSTP authentication was accepted")
	}
	reloaded, err := New(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Close()
	if got := reloaded.data.Nodes[2]; got.Name != "Renamed" || !strings.Contains(got.URL, "vpn:p%40ss@") {
		t.Fatal("SSTP credentials or name did not survive edit and reload")
	}
}

func TestBridgeImportBase64TURNURI(t *testing.T) {
	text := base64.StdEncoding.EncodeToString([]byte("turn:relay.example?transport=tcp"))
	m, err := New("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	rows, err := m.Import(text)
	if err != nil || len(rows) != 1 || rows[0].Status != "added" {
		t.Fatalf("base64 TURN import = %+v, %v", rows, err)
	}
}

func TestMissingBridgeFailsPinnedRequestWithoutDirectFallback(t *testing.T) {
	t.Setenv("WB2A_PROXY_BRIDGE", filepath.Join(t.TempDir(), "missing"))
	m, err := New("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	id := addProxy(t, m, "turn://relay.example")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:1", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.DoPinned(http.DefaultClient, req, id)
	var routeErr *Error
	if !errors.As(err, &routeErr) || routeErr.ProxyID != id || !strings.Contains(routeErr.Reason, "bridge executable missing") {
		t.Fatalf("expected a safe bridge error for the selected route, got %v", err)
	}
}
