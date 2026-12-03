package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pion/stun/v4"
)

func startIPCTest(t *testing.T, dial dialFunc, busy bool) (net.Conn, <-chan struct{}) {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() { client.Close() })
	client.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		handleBridgeIPC(t.Context(), server, dial, "fixture", busy)
	}()
	return client, done
}

func TestBridgeDialStopsWhenClientCloses(t *testing.T) {
	dialStarted := make(chan context.Context, 1)
	client, done := startIPCTest(t, func(ctx context.Context, _ string) (net.Conn, error) {
		dialStarted <- ctx
		<-ctx.Done()
		return nil, ctx.Err()
	}, false)
	if err := json.NewEncoder(client).Encode(bridgeDialRequest{"fixture", "example.com:80", 30_000}); err != nil {
		t.Fatal(err)
	}
	select {
	case ctx := <-dialStarted:
		client.Close()
		select {
		case <-ctx.Done():
			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatal(ctx.Err())
			}
		case <-time.After(time.Second):
			t.Fatal("client disconnect did not cancel the dial")
		}
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	<-done
}

func TestBridgeDialUsesBudgetAndControlledErrors(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		busy         bool
		dial         dialFunc
	}{
		{name: "busy", status: "busy", busy: true},
		{name: "dns", status: "dns", dial: func(context.Context, string) (net.Conn, error) {
			return nil, protocolError{"sstp_target_connect_failed", errors.New("target_dns_failed")}
		}},
		{name: "timeout", status: "timeout", dial: func(ctx context.Context, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}},
		{name: "untrusted diagnostic", status: "connect", dial: func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("fixture-private-value")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, done := startIPCTest(t, tc.dial, tc.busy)
			if err := json.NewEncoder(client).Encode(bridgeDialRequest{"fixture", "example.com:80", 50}); err != nil {
				t.Fatal(err)
			}
			var reply bridgeDialReply
			if err := json.NewDecoder(client).Decode(&reply); err != nil || reply.Status != tc.status {
				t.Fatalf("reply = %+v, %v", reply, err)
			}
			<-done
		})
	}
}

func TestBridgeDialPreservesBufferedPayload(t *testing.T) {
	peer, upstream := net.Pipe()
	defer peer.Close()
	client, done := startIPCTest(t, func(context.Context, string) (net.Conn, error) { return upstream, nil }, false)
	clientWrite := make(chan error, 1)
	go func() {
		header, _ := json.Marshal(bridgeDialRequest{"fixture", "example.com:80", 500})
		_, err := client.Write(append(header, "\nfirst request"...))
		clientWrite <- err
	}()
	reader := bufio.NewReader(client)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "\"ok\"") {
		t.Fatalf("reply = %q, %v", line, err)
	}
	got := make([]byte, len("first request"))
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(peer, got); err != nil || string(got) != "first request" {
		t.Fatalf("buffered payload = %q, %v", got, err)
	}
	if err := <-clientWrite; err != nil {
		t.Fatal(err)
	}
	client.Close()
	peer.Close()
	<-done
}

func TestAnonymousTURNProbeFallsBackToIPv6(t *testing.T) {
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
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(time.Second))
				req, err := readSTUNRaw(conn)
				if err != nil {
					return
				}
				family, err := req.Get(stun.AttrRequestedAddressFamily)
				if err != nil || len(family) != 4 {
					return
				}
				if family[0] == 1 {
					_ = writeSTUNRaw(conn, errorReply(req, 440))
				} else {
					_ = writeSTUNRaw(conn, successReply(req))
				}
			}()
		}
	}()
	mode, err := detectTURNMode(t.Context(), config{Server: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}, nil)
	if err != nil || mode != "anonymous" {
		t.Fatalf("IPv6 anonymous allocation reported as %q: %v", mode, err)
	}
}
