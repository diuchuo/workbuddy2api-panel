package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"time"
)

const bridgeWireVersion = 2

type bridgeDialRequest struct {
	Token     string `json:"token"`
	Target    string `json:"target"`
	TimeoutMS int64  `json:"timeout_ms"`
}

type bridgeDialReply struct {
	Status string `json:"status"`
}

func handleBridgeIPC(ctx context.Context, conn net.Conn, dial dialFunc, token string, busy bool) {
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return
	}
	var request bridgeDialRequest
	if err := json.Unmarshal(line, &request); err != nil ||
		subtle.ConstantTimeCompare([]byte(request.Token), []byte(token)) != 1 {
		return
	}
	encoder := json.NewEncoder(conn)
	if busy {
		_ = encoder.Encode(bridgeDialReply{"busy"})
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	budget := time.Duration(max(1, min(30_000, request.TimeoutMS))) * time.Millisecond
	upstream, err := dialUntilPeerCloses(ctx, conn, reader, budget, dial, request.Target)
	if err != nil {
		conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = encoder.Encode(bridgeDialReply{bridgeStatus(err)})
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stop()

	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := encoder.Encode(bridgeDialReply{"ok"}); err != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	relay(withBufferedInput(conn, reader), upstream)
}

// Watch the local connection until the upstream dial completes. Peek leaves
// any bytes sent early buffered for the relay. The read deadline joins the
// watcher before the stream is handed off.
func dialUntilPeerCloses(ctx context.Context, conn net.Conn, reader *bufio.Reader, budget time.Duration, dial dialFunc, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		if _, err := reader.Peek(1); err != nil {
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				cancel()
			}
		}
	}()
	upstream, err := dial(ctx, addr)
	if wakeErr := conn.SetReadDeadline(time.Now()); wakeErr != nil {
		conn.Close()
	}
	<-finished
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = ctxErr
	}
	if err != nil {
		if upstream != nil {
			upstream.Close()
		}
		return nil, err
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		upstream.Close()
		return nil, err
	}
	return upstream, nil
}

type bufferedInputConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c bufferedInputConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (c bufferedInputConn) CloseWrite() error {
	if writer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return c.Conn.Close()
}

func withBufferedInput(conn net.Conn, reader *bufio.Reader) net.Conn {
	if reader.Buffered() == 0 {
		return conn
	}
	return bufferedInputConn{Conn: conn, reader: reader}
}

func bridgeStatus(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		switch cause.Error() {
		case "server_dns_failed":
			return "server_dns"
		case "server_connect_failed":
			return "server_connect"
		case "target_dns_failed":
			return "dns"
		case "target_address_family_unsupported":
			return "address"
		case "turn_auth_failed":
			return "auth"
		case "server_tls_failed_check_ca_sni":
			return "tls"
		}
	}
	var proto protocolError
	if errors.As(err, &proto) && proto.code == "turn_allocate_failed_check_credentials_and_rfc6062" {
		return "allocate"
	}
	return "connect"
}
