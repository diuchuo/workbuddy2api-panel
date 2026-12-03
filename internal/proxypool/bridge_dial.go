package proxypool

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"time"
)

type bridgeIPCDialer struct {
	addr, token string
	dialer      *net.Dialer
}

func (d bridgeIPCDialer) DialContext(ctx context.Context, network, target string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, bridgeError("proxy bridge requires TCP")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := d.dialer.DialContext(ctx, "tcp4", d.addr)
	if err != nil {
		return nil, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			raw.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()

	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, err
	}
	request := struct {
		Token     string `json:"token"`
		Target    string `json:"target"`
		TimeoutMS int64  `json:"timeout_ms"`
	}{d.token, target, max(1, time.Until(deadline).Milliseconds())}
	if err := json.NewEncoder(raw).Encode(request); err != nil {
		return nil, bridgeDialIOError(ctx)
	}
	reader := bufio.NewReader(raw)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return nil, bridgeDialIOError(ctx)
	}
	var reply struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(line, &reply); err != nil {
		return nil, bridgeError("invalid proxy bridge reply")
	}
	if reply.Status != "ok" {
		return nil, bridgeDialError(reply.Status)
	}
	if !stop() || ctx.Err() != nil {
		return nil, bridgeDialIOError(ctx)
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	handedOff = true
	if reader.Buffered() != 0 {
		return &bufferedConn{Conn: raw, r: reader}, nil
	}
	return raw, nil
}

func bridgeDialIOError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return bridgeError("proxy bridge closed the connection during setup")
}

func bridgeDialError(status string) error {
	switch status {
	case "busy":
		return errBridgeBusy
	case "dns":
		return bridgeError("proxy bridge target DNS lookup failed")
	case "server_dns":
		return bridgeError("proxy server DNS lookup failed")
	case "server_connect":
		return bridgeError("proxy bridge could not connect to the proxy server")
	case "auth":
		return errProxyAuth
	case "allocate":
		return bridgeError("TURN allocation failed (check credentials and RFC 6062 TCP support)")
	case "tls":
		return bridgeError("proxy server TLS verification or handshake failed (check CA and SNI)")
	case "timeout":
		return context.DeadlineExceeded
	case "address":
		return bridgeError("proxy bridge target address family is unsupported")
	case "connect":
		return bridgeError("proxy bridge could not connect to the target")
	default:
		return bridgeError("invalid proxy bridge reply")
	}
}
