package proxypool

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

const bridgeStartupTimeout = 35 * time.Second

type bridgeError string

func (e bridgeError) Error() string { return string(e) }

// This JSON is sent over the child's stdin. Keeping it open ties the child to
// the parent even if the server is terminated without running its defers.
type bridgeConfig struct {
	Scheme     string `json:"scheme"`
	Server     string `json:"server"`
	Port       int    `json:"server_port"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	ServerName string `json:"tls_server_name"`
	CAFile     string `json:"ca_file"`
	Insecure   bool   `json:"insecure"`
	Realm      string `json:"realm"`
	MTU        int    `json:"mtu"`
	SOCKSToken string `json:"socks_token"`
}

type bridgeRoute struct {
	config bridgeConfig
	dialer *net.Dialer

	mu      sync.Mutex
	process *bridgeProcess
	users   int
	retired bool
}

type bridgeProcess struct {
	stop  context.CancelFunc
	ready chan struct{}
	done  chan struct{}
	dial  proxy.ContextDialer // published by closing ready
	err   error
}

func (m *Manager) setBridgeTransportLocked(tr *http.Transport, id string, u *url.URL, tlsOver TLSOverFunc) {
	if m.bridges == nil {
		m.bridges = make(map[string]*bridgeRoute)
	}
	route := m.bridges[id]
	if route == nil {
		route = &bridgeRoute{config: bridgeConfigFromURL(u), dialer: m.dialer}
		m.bridges[id] = route
	}
	tr.DialContext = route.dialContext
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := route.dialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return tlsOver(ctx, raw, addr)
	}
}

func (r *bridgeRoute) retire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.retired = true
	if r.users == 0 && r.process != nil {
		r.process.stop()
	}
}

func (r *bridgeRoute) release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.users--
	if r.retired && r.users == 0 && r.process != nil {
		r.process.stop()
	}
}

func (r *bridgeRoute) acquire() *bridgeProcess {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.retired {
		return nil
	}
	if r.process != nil {
		select {
		case <-r.process.done:
			r.process = nil
		default:
		}
	}
	if r.process == nil {
		ctx, cancel := context.WithCancel(context.Background())
		r.process = &bridgeProcess{stop: cancel, ready: make(chan struct{}), done: make(chan struct{})}
		go r.process.run(ctx, r.config, r.dialer)
	}
	r.users++
	return r.process
}

func (r *bridgeRoute) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p := r.acquire()
	if p == nil {
		return nil, bridgeError("proxy bridge route changed")
	}
	select {
	case <-ctx.Done():
		r.release()
		return nil, ctx.Err()
	case <-p.ready:
	}
	if p.err != nil {
		r.release()
		return nil, p.err
	}
	if r.dialer.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.dialer.Timeout)
		defer cancel()
	}
	conn, err := p.dial.DialContext(ctx, network, addr)
	if err != nil {
		r.release()
		return nil, err
	}
	return &bridgeConn{Conn: conn, release: r.release}, nil
}

type bridgeConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *bridgeConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func findBridge() (string, error) {
	if path := os.Getenv("WB2A_PROXY_BRIDGE"); path != "" {
		return exec.LookPath(path)
	}
	name := "wb2api-proxy-bridge"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if self, err := os.Executable(); err == nil {
		path := filepath.Join(filepath.Dir(self), name)
		if _, err := exec.LookPath(path); err == nil {
			return path, nil
		}
	}
	return exec.LookPath(name)
}

func (p *bridgeProcess) run(ctx context.Context, cfg bridgeConfig, dialer *net.Dialer) {
	defer close(p.done)
	defer p.stop()

	cmd, dial, err := startBridge(ctx, cfg, dialer)
	p.dial, p.err = dial, err
	close(p.ready)
	if cmd != nil {
		if err != nil {
			p.stop()
		}
		_ = cmd.Wait()
	}
}

func startBridge(ctx context.Context, cfg bridgeConfig, dialer *net.Dialer) (*exec.Cmd, proxy.ContextDialer, error) {
	path, err := findBridge()
	if err != nil {
		return nil, nil, bridgeError("proxy bridge executable missing (wb2api-proxy-bridge)")
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, nil, bridgeError("proxy bridge credentials could not be generated")
	}
	cfg.SOCKSToken = hex.EncodeToString(token[:])
	payload, err := json.Marshal(cfg)
	if err != nil || len(payload) >= 65536 {
		return nil, nil, bridgeError("proxy bridge configuration is too large")
	}

	cmd := exec.CommandContext(ctx, path)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, bridgeError("proxy bridge pipe could not be opened")
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, nil, bridgeError("proxy bridge pipe could not be opened")
	}
	cmd.Cancel = stdin.Close
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		return nil, nil, bridgeError("proxy bridge executable failed to start")
	}
	defer stdout.Close()
	go func() { _, _ = stdin.Write(append(payload, '\n')) }()
	reply := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadSlice('\n')
		reply <- string(line)
	}()
	timer := time.NewTimer(bridgeStartupTimeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return cmd, nil, ctx.Err()
	case <-timer.C:
		return cmd, nil, bridgeError("proxy bridge startup timed out")
	case line := <-reply:
		var result struct {
			Port  int    `json:"port"`
			Error string `json:"error"`
		}
		if json.Unmarshal([]byte(line), &result) != nil {
			return cmd, nil, bridgeError("proxy bridge exited before it was ready")
		}
		if result.Error != "" {
			return cmd, nil, bridgeStartupError(result.Error)
		}
		if result.Port < 1 || result.Port > 65535 {
			return cmd, nil, bridgeError("proxy bridge returned an invalid port")
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(result.Port))
		auth := &proxy.Auth{User: "wb2api", Password: cfg.SOCKSToken}
		dial, err := proxy.SOCKS5("tcp", addr, auth, dialer)
		if err != nil {
			return cmd, nil, bridgeError("proxy bridge SOCKS dialer could not be created")
		}
		return cmd, dial.(proxy.ContextDialer), nil
	}
}

func bridgeStartupError(code string) bridgeError {
	switch code {
	case "turn_probe_failed_check_server":
		return "TURN relay probe failed"
	case "turn_credentials_required":
		return "TURN relay requires credentials"
	case "sstp_auth_failed_requires_mschapv2":
		return "SSTP authentication failed (MS-CHAPv2 required)"
	case "sstp_handshake_timeout":
		return "SSTP handshake timed out"
	case "sstp_handshake_failed_check_tls_credentials_and_mschapv2":
		return "SSTP handshake failed (check TLS, credentials and MS-CHAPv2)"
	case "sstp_custom_ca_requires_linux":
		return "custom SSTP CA files require Linux"
	case "ca_read_failed", "ca_invalid_pem", "ca_setenv_failed":
		return "proxy bridge CA file could not be loaded"
	default:
		return "proxy bridge startup failed"
	}
}

func bridgeErrorMessage(err error, fallback string) string {
	var bridgeErr bridgeError
	if errors.As(err, &bridgeErr) {
		return bridgeErr.Error()
	}
	return fallback
}
