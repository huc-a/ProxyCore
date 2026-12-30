package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

type Node struct {
	Alias                                           string
	Name, Kind, Host, User, Secret, Fingerprint     string
	Port                                            int
	Network, SNI, Path, WSHost, ClientFP            string
	TLS                                             bool
	KeyAuth                                         bool
	PrivateKey                                      string `json:",omitempty"`
	Passphrase                                      string `json:",omitempty"`
	Cipher, Flow, PublicKey, ShortID, SpiderX, ALPN string
	ServiceName, Authority                          string
	MultiMode                                       bool
	ECH, XHTTPMode                                  string
	Source, SourceName                              string
}
type Route struct {
	Peers, Backups string
	Alias          string
	Port           int
	Entry, Exit    string
	NoReconnect    bool
	Resume         bool
}
type Library struct {
	Nodes         []Node
	Routes        []Route
	Subscriptions []Subscription
}

func (n Node) addr() string { return net.JoinHostPort(n.Host, strconv.Itoa(n.Port)) }

func (n Node) residential() bool { return n.Kind == "socks5" || n.Kind == "http" || n.Kind == "https" }

func (l Library) node(name string) Node {
	for _, n := range l.Nodes {
		if n.Name == name {
			return n
		}
	}
	return Node{}
}

func validHost(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	if h == "" || len(h) > 253 {
		return false
	}
	for _, p := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if len(p) < 1 || len(p) > 63 || p[0] == '-' || p[len(p)-1] == '-' {
			return false
		}
		for _, r := range p {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func (n Node) validate() error {
	if strings.TrimSpace(n.Name) == "" || len(n.Name) > 180 || strings.ContainsAny(n.Name, "\r\n\x00") {
		return errors.New("请填写有效的节点名称")
	}
	if !validHost(n.Host) || n.Port < 1 || n.Port > 65535 {
		return errors.New("请检查服务器 IP、域名和端口")
	}
	if n.Passphrase != "" || n.KeyAuth != (n.PrivateKey != "") || n.KeyAuth && n.Kind != "ssh" {
		return errors.New("请检查私钥登录方式")
	}
	switch n.Kind {
	case "ssh":
		if n.User == "" || (n.KeyAuth && (n.PrivateKey == "" || n.Secret != "")) || (!n.KeyAuth && n.Secret == "") {
			return errors.New("请填写 SSH 用户名和密码或私钥")
		}
		b, e := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(n.Fingerprint, "SHA256:"))
		if !strings.HasPrefix(n.Fingerprint, "SHA256:") || e != nil || len(b) != 32 {
			return errors.New("请先核对 SSH 主机指纹")
		}
	case "socks5", "http", "https":
		if n.User == "" && n.Secret != "" || n.Kind == "socks5" && (len(n.User) > 255 || len(n.Secret) > 255 || n.User != "" && n.Secret == "") {
			return errors.New("代理账号或密码不符合协议要求")
		}
	case "trojan", "vless", "vmess", "shadowsocks":
		if err := n.validateTransport(); err != nil {
			return err
		}
		if n.Secret == "" {
			return errors.New("请填写节点凭据")
		}
		if n.Kind == "vless" || n.Kind == "vmess" {
			if _, e := uuid.Parse(n.Secret); e != nil {
				return errors.New("节点 UUID 无效")
			}
		}
		if n.SNI != "" && !validHost(n.SNI) || strings.ContainsAny(n.Path+n.WSHost, "\r\n") {
			return errors.New("节点 TLS 或 WebSocket 参数不正确")
		}
	default:
		return errors.New("不支持此节点类型")
	}
	return nil
}

func validAlias(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= 48 && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (l Library) validate() error {
	names := map[string]bool{}
	for _, n := range l.Nodes {
		if !validAlias(n.Alias) {
			return errors.New("节点别名最多 48 个字符，不能包含控制字符")
		}
		if names[n.Name] {
			return errors.New("节点名称重复")
		}
		if e := n.validate(); e != nil {
			return e
		}
		names[n.Name] = true
	}
	used := map[int]bool{}
	for _, r := range l.Routes {
		if !validAlias(r.Alias) {
			return errors.New("线路名称最多 48 个字符，不能包含控制字符")
		}
		if r.Port < 1024 || r.Port > 65535 || used[r.Port] {
			return fmt.Errorf("端口 %d 重复或超出 1024–65535", r.Port)
		}
		used[r.Port] = true
		if !names[r.Entry] {
			return errors.New("请选择有效的入口节点")
		}
		seen := map[string]bool{r.Entry: true}
		for _, name := range append(members(r.Peers), members(r.Backups)...) {
			if !names[name] || seen[name] || (r.Exit != "" && l.node(name).residential()) {
				return errors.New("候选节点不存在、重复或不能串联住宅出口")
			}
			seen[name] = true
		}
		if r.Exit != "" && (!l.node(r.Exit).residential() || l.node(r.Entry).residential()) {
			return errors.New("组合模式需要一个高速节点或 SSH 入口和一个住宅代理")
		}
	}
	return nil
}
