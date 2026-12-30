package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type listener struct {
	pool  *routePool
	entry Node
	net.Listener
	upstream
	ctx              context.Context
	cancel           context.CancelFunc
	wg               sync.WaitGroup
	active, failures atomic.Int64
}

func listen(ctx context.Context, port int, entry, exit Node) (*listener, error) {
	return listenRoute(ctx, port, entry, exit, true)
}
func listenRoute(ctx context.Context, port int, entry, exit Node, auto bool, items ...candidate) (*listener, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return nil, errors.New("本地端口被占用或不可用，请更换端口")
	}
	child, cancel := context.WithCancel(ctx)
	var u upstream
	var pool *routePool
	if len(items) > 0 {
		u, pool = poolUpstream(child, items, exit, auto)
	} else {
		u, err = buildUpstream(child, entry, exit, auto)
	}
	if err != nil {
		cancel()
		ln.Close()
		return nil, err
	}
	l := &listener{pool: pool, entry: entry, Listener: ln, upstream: u, ctx: child, cancel: cancel}
	l.wg.Add(1)
	go l.accept()
	return l, nil
}

func (l *listener) stop() {
	l.cancel()
	l.Listener.Close()
	l.upstream.close()
	l.wg.Wait()
}

func (l *listener) accept() {
	defer l.wg.Done()
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		if l.active.Load() >= 256 {
			c.Close()
			continue
		}
		l.active.Add(1)
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			defer l.active.Add(-1)
			defer c.Close()
			cleanup := context.AfterFunc(l.ctx, func() { c.Close() })
			defer cleanup()
			if err := l.serve(c); err != nil && l.ctx.Err() == nil {
				l.failures.Add(1)
			}
		}()
	}
}

func socksTarget(r *bufio.Reader, c net.Conn) (string, error) {
	var header [4]byte
	if _, e := io.ReadFull(r, header[:2]); e != nil {
		return "", e
	}
	methods := make([]byte, int(header[1]))
	if _, e := io.ReadFull(r, methods); e != nil {
		return "", e
	}
	if !strings.ContainsRune(string(methods), 0) {
		c.Write([]byte{5, 255})
		return "", errors.New("需要免认证 SOCKS5")
	}
	if _, e := c.Write([]byte{5, 0}); e != nil {
		return "", e
	}
	if _, e := io.ReadFull(r, header[:]); e != nil {
		return "", e
	}
	if header[0] != 5 || header[1] != 1 || header[2] != 0 {
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", errors.New("仅支持 TCP CONNECT")
	}
	var size int
	switch header[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		b, e := r.ReadByte()
		if e != nil {
			return "", e
		}
		size = int(b)
	default:
		return "", errors.New("无效地址类型")
	}
	b := make([]byte, size+2)
	if _, e := io.ReadFull(r, b); e != nil {
		return "", e
	}
	host := string(b[:size])
	if header[3] != 3 {
		host = net.IP(b[:size]).String()
	}
	return net.JoinHostPort(host, strconv.Itoa(int(b[size])*256+int(b[size+1]))), nil
}

func (l *listener) serve(c net.Conn) error {
	c.SetDeadline(time.Now().Add(20 * time.Second))
	bounded := &io.LimitedReader{R: c, N: 65536}
	r := bufio.NewReader(bounded)
	first, err := r.Peek(1)
	if err != nil {
		return err
	}
	socks := first[0] == 5
	var req *http.Request
	var dest string
	if socks {
		dest, err = socksTarget(r, c)
	} else {
		req, err = http.ReadRequest(r)
		if err == nil {
			if req.Method == "CONNECT" {
				dest = req.Host
			} else if req.URL.Scheme == "http" && req.URL.Host != "" {
				dest = req.URL.Host
				if req.URL.Port() == "" {
					dest = net.JoinHostPort(req.URL.Hostname(), "80")
				}
			} else {
				io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
				return errors.New("需要绝对网址")
			}
		}
	}
	if err != nil {
		return err
	}
	bounded.N = 1 << 62
	host, port, err := net.SplitHostPort(dest)
	p, e := strconv.ParseUint(port, 10, 16)
	if err != nil || !validHost(host) || e != nil || p == 0 {
		return errors.New("目标地址无效")
	}
	dst, err := l.dial(l.ctx, dest)
	if err != nil {
		if socks {
			c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		} else {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		}
		return err
	}
	defer dst.Close()
	cleanup := context.AfterFunc(l.ctx, func() { dst.Close() })
	defer cleanup()
	c.SetDeadline(time.Time{})
	switch {
	case socks:
		_, err = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	case req.Method == "CONNECT":
		_, err = fmt.Fprint(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	default:
		req.Close = true
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Proxy-Connection")
		if err = req.Write(dst); err != nil {
			return err
		}
		_, err = io.Copy(c, dst)
		return err
	}
	if err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(dst, r)
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			half.CloseWrite()
		} else {
			dst.Close()
		}
	}()
	_, _ = io.Copy(c, dst)
	c.Close()
	dst.Close()
	<-done
	return nil
}
