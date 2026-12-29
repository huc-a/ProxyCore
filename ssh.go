package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

var errSSHIdentity = errors.New("SSH 主机指纹已变化，已阻止登录，请从可信渠道核实")
var errSSHAuth = errors.New("SSH 认证失败，请检查用户名和密码")

func sshConnect(ctx context.Context, n Node, probe bool) (*ssh.Client, string, error) {
	var fp string
	cfg := &ssh.ClientConfig{User: n.User, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp = ssh.FingerprintSHA256(key)
		if probe || fp != n.Fingerprint {
			return errors.New("主机指纹未确认")
		}
		return nil
	}}
	if !probe {
		cfg.Auth = []ssh.AuthMethod{ssh.Password(n.Secret)}
	}
	raw, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", n.addr())
	if err != nil {
		return nil, "", errors.New("SSH 服务器连接失败，请检查地址和端口")
	}
	_ = raw.SetDeadline(time.Now().Add(12 * time.Second))
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	c, ch, req, err := ssh.NewClientConn(raw, n.addr(), cfg)
	stop()
	if err != nil {
		raw.Close()
		if probe && fp != "" {
			return nil, fp, nil
		}
		if fp != "" && fp != n.Fingerprint {
			return nil, "", errSSHIdentity
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, "", errSSHAuth
		}
		return nil, "", errors.New("SSH 握手失败，请检查服务器及网络")
	}
	_ = raw.SetDeadline(time.Time{})
	return ssh.NewClient(c, ch, req), fp, nil
}

func (a *App) SSHFingerprint(host string, port int, user string) (string, error) {
	if !validHost(host) || port < 1 || port > 65535 || user == "" {
		return "", errors.New("请填写服务器、端口和用户名")
	}
	_, fp, err := sshConnect(a.ctx, Node{Host: host, Port: port, User: user}, true)
	return fp, err
}
