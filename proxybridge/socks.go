// SOCKS5 front-end: bounded accept loop, greeting/request parsing and the
// overloaded-refusal path. Split out of main.go (2026-11 P2-5, zero code
// changes — the process entry point stays in main.go).
package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// ENG-P2-2（2026-11 审查）：高负载下 fd 耗尽（EMFILE/ENFILE）或连接被
// 中止（ECONNABORTED）时 Accept 返回错误，但这类错误是**可自愈**的——
// 描述符释放后即可恢复。若直接退出整个桥进程，所有在飞中继陪葬，
// 桥接重启期间该节点全部请求中断。
func isTransientAcceptError(err error) bool {
	if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func serveSOCKS(ctx context.Context, listener net.Listener, dial dialFunc, token string) error {
	return serveBridge(ctx, listener, func(ctx context.Context, conn net.Conn, busy bool) {
		if busy {
			refuseOverloaded(conn, token)
		} else {
			handleSOCKS(ctx, conn, dial, token)
		}
	})
}

func serveBridge(ctx context.Context, listener net.Listener, handle func(context.Context, net.Conn, bool)) error {
	ctx, cancel := context.WithCancel(ctx)
	var workers, refusers sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer func() {
		cancel()
		stop()
		listener.Close()
		workers.Wait()
		refusers.Wait()
	}()
	slots := make(chan struct{}, 128)
	// Refusals run on their own bounded pool: answering inline in the
	// accept loop let one slow client stall the loop (and thus every
	// other incoming connection) for the full 5-second refusal deadline.
	// Beyond the pool, saturated connections are dropped without a reply.
	refusals := make(chan struct{}, 64)
	// ENG-P2-2：瞬时 accept 错误有界退避重试（100ms × 10 次，成功即复位
	// 计数）；仅持续性错误（listener 真正不可用）才终止进程。
	transientAccepts := 0
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if isTransientAcceptError(err) && transientAccepts < 10 {
				transientAccepts++
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(100 * time.Millisecond):
				}
				continue
			}
			return errors.New("accept_failed")
		}
		transientAccepts = 0
		select {
		case slots <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				handle(ctx, conn, false)
			}()
		default:
			// Overloaded: finish enough of the SOCKS exchange to
			// reply with a real failure code instead of a bare
			// reset, so the caller can tell proxy saturation
			// apart from a network error and fail over correctly.
			select {
			case refusals <- struct{}{}:
				refusers.Add(1)
				go func() {
					defer refusers.Done()
					defer func() { <-refusals }()
					defer conn.Close()
					stop := context.AfterFunc(ctx, func() { conn.Close() })
					defer stop()
					handle(ctx, conn, true)
				}()
			default:
				conn.Close()
			}
		}
	}
}

func socksReply(conn net.Conn, code byte) error {
	_, err := conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

// readSOCKSGreeting consumes the SOCKS5 client greeting (version + method
// list) and returns the offered methods. Shared by handleSOCKS and
// refuseOverloaded so both parse the wire format identically (2026-11
// review convergence: previously duplicated). The caller is responsible for
// having set a deadline on conn.
func readSOCKSGreeting(conn net.Conn) ([]byte, bool) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil || header[0] != 5 || header[1] == 0 {
		return nil, false
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return nil, false
	}
	return methods, true
}

// refuseOverloaded answers a CONNECT with "general SOCKS server failure"
// when the bridge is at its concurrency limit. Best effort: any parse
// error just drops the connection.
func refuseOverloaded(conn net.Conn, token string) {
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if !authenticateSOCKS(conn, token) {
		return
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(conn, request); err != nil {
		return
	}
	socksReply(conn, 1)
	diagnostic("socks_overloaded")
}

// The packaged bridge always requires a per-process token. The empty-token
// mode lets protocol tests exercise the legacy local SOCKS fixture.
func authenticateSOCKS(conn net.Conn, token string) bool {
	methods, ok := readSOCKSGreeting(conn)
	if !ok {
		return false
	}
	method := byte(2)
	if token == "" {
		method = 0
	}
	if !slices.Contains(methods, method) {
		_, _ = conn.Write([]byte{5, 255})
		return false
	}
	if _, err := conn.Write([]byte{5, method}); err != nil {
		return false
	}
	if method == 0 {
		return true
	}
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil || header[0] != 1 || header[1] == 0 {
		return false
	}
	user := make([]byte, int(header[1])+1)
	if _, err := io.ReadFull(conn, user); err != nil {
		return false
	}
	password := make([]byte, int(user[len(user)-1]))
	if _, err := io.ReadFull(conn, password); err != nil {
		return false
	}
	valid := string(user[:len(user)-1]) == "wb2api" && subtle.ConstantTimeCompare(password, []byte(token)) == 1
	status := byte(1)
	if valid {
		status = 0
	}
	_, err := conn.Write([]byte{1, status})
	return valid && err == nil
}

func handleSOCKS(ctx context.Context, conn net.Conn, dial dialFunc, token string) {
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if !authenticateSOCKS(conn, token) {
		return
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(conn, request); err != nil || request[0] != 5 || request[2] != 0 {
		return
	}
	if request[1] != 1 {
		socksReply(conn, 7) // CONNECT only: no BIND or UDP ASSOCIATE.
		return
	}
	var host string
	switch request[3] {
	case 1, 4:
		size := 4
		if request[3] == 4 {
			size = 16
		}
		addr := make([]byte, size)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	case 3:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil || length[0] == 0 {
			return
		}
		addr := make([]byte, int(length[0]))
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		host = string(addr)
	default:
		socksReply(conn, 8)
		return
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(conn, port); err != nil {
		return
	}
	reader := bufio.NewReader(conn)
	upstream, err := dialUntilPeerCloses(ctx, conn, reader, 30*time.Second, dial,
		net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1]))))
	if err != nil {
		diagnostic(err.Error())
		// ENG-P2-1（2026-11 审查）：握手期设的 30 秒 deadline 从 Accept
		// 后起算，拨号叉把预算耗尽时连接 deadline 已过期，失败码写不
		// 出去——调用方只能看到裸 reset，无法按错误码 failover。
		// 写回包前刷新 deadline，保住「按失败码切换节点」的契约。
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		socksReply(conn, 1)
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stop()
	// 同理：拨号接近预算上限时成功回包也可能撞上过期 deadline。
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := socksReply(conn, 0); err != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	upstream.SetDeadline(time.Time{})
	relay(withBufferedInput(conn, reader), upstream)
}
