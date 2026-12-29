package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/proxy"
)

type dialFunc func(context.Context, string) (net.Conn, error)
type upstream struct {
	dial    dialFunc
	close   func() error
	session *sshSession
}

func (d dialFunc) Dial(_ string, addr string) (net.Conn, error) { return d(context.Background(), addr) }

func (d dialFunc) DialContext(ctx context.Context, _ string, addr string) (net.Conn, error) {
	return d(ctx, addr)
}

func direct(ctx context.Context, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 12 * time.Second}).DialContext(ctx, "tcp", addr)
}

func openUpstream(ctx context.Context, n, exit Node) (upstream, error) {
	return buildUpstream(ctx, n, exit, true)
}
func buildUpstream(ctx context.Context, n, exit Node, auto bool) (upstream, error) {
	u := upstream{dial: direct, close: func() error { return nil }}
	switch n.Kind {
	case "ssh":
		client, _, err := sshConnect(ctx, n, false)
		if err != nil {
			return u, err
		}
		session := newSSHSession(ctx, n, client, auto)
		u = upstream{dial: session.dial, close: session.close, session: session}
	case "vless", "trojan", "vmess", "shadowsocks":
		var err error
		u, err = xrayOutbound(n)
		if err != nil {
			return u, err
		}
	case "http", "https", "socks5":
		exit = n
	default:
		return u, errors.New("无法识别入口")
	}
	if exit.Name != "" {
		u.dial = viaProxy(u.dial, exit)
	}
	if auto {
		u.dial = retryConnect(u.dial)
	}
	return u, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// Limit negotiation independently of the connection lifetime. SSH channels
// and Xray virtual streams do not necessarily implement SetDeadline.
func viaProxy(base dialFunc, n Node) dialFunc {
	return func(ctx context.Context, dst string) (net.Conn, error) {
		conn, err := base(ctx, n.addr())
		if err != nil {
			return nil, err
		}
		timer := time.AfterFunc(15*time.Second, func() { conn.Close() })
		defer timer.Stop()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		var result net.Conn
		defer func() {
			if result == nil {
				conn.Close()
			}
		}()
		if n.Kind == "socks5" {
			var auth *proxy.Auth
			if n.User != "" {
				auth = &proxy.Auth{User: n.User, Password: n.Secret}
			}
			sock, err := proxy.SOCKS5("tcp", n.addr(), auth, dialFunc(func(context.Context, string) (net.Conn, error) { return conn, nil }))
			if err != nil {
				return nil, err
			}
			result, err = sock.Dial("tcp", dst)
			return result, err
		}
		c := conn
		if n.Kind == "https" {
			t := tls.Client(c, &tls.Config{ServerName: n.Host, MinVersion: tls.VersionTLS12})
			if err = t.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			c = t
		}
		auth := ""
		if n.User != "" {
			auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(n.User+":"+n.Secret)) + "\r\n"
		}
		if _, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", dst, dst, auth); err != nil {
			return nil, err
		}
		r := bufio.NewReader(c)
		res, err := http.ReadResponse(r, &http.Request{Method: "CONNECT"})
		if err != nil || res.StatusCode != 200 {
			return nil, errors.New("上游拒绝 CONNECT")
		}
		result = &bufferedConn{c, r}
		return result, nil
	}
}
