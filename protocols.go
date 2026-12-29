package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

func decode64(s string) (string, error) {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimSpace(s))
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(b) == 0 || !utf8.Valid(b) {
		return "", errLink
	}
	return string(b), nil
}

func parseSS(s string) (Node, error) {
	s, label, _ := strings.Cut(s, "#")
	name, e := decodePart(label)
	if e != nil {
		return Node{}, errLink
	}
	s, query, _ := strings.Cut(s, "?")
	if query != "" {
		return Node{}, errors.New("暂不支持 Shadowsocks 插件或附加参数")
	}
	if !strings.Contains(s, "@") {
		s, e = decode64(s)
		if e != nil {
			return Node{}, errLink
		}
	} else {
		s = strings.TrimSuffix(s, "/")
	}
	at := strings.LastIndexByte(s, '@')
	if at <= 0 {
		return Node{}, errLink
	}
	auth, addr := s[:at], s[at+1:]
	if !strings.Contains(auth, ":") {
		auth, e = decode64(auth)
	} else {
		auth, e = decodePart(auth)
	}
	if e != nil {
		return Node{}, errLink
	}
	cipher, pass, ok := strings.Cut(auth, ":")
	host, p, e := net.SplitHostPort(addr)
	if !ok || e != nil {
		return Node{}, errLink
	}
	port, e := strconv.Atoi(p)
	if e != nil {
		return Node{}, errLink
	}
	return Node{Kind: "shadowsocks", Name: name, Host: host, Port: port, Network: "tcp", Cipher: strings.ToLower(cipher), Secret: pass}, nil
}

func parseVMess(s string) (Node, error) {
	s, label, _ := strings.Cut(s, "#")
	raw, e := decode64(s)
	var d struct {
		PS, Add, ID, Net, Type, Host, Path, TLS, SNI, FP, Scy, ALPN, ServiceName, Authority, Flow string
		Port, Aid                                                                                 json.Number
		AllowInsecure                                                                             any
	}
	if e != nil || json.Unmarshal([]byte(raw), &d) != nil {
		return Node{}, errLink
	}
	if v := d.AllowInsecure; v != nil && v != false && v != "false" && v != float64(0) && v != "0" {
		return Node{}, errors.New("不允许跳过 TLS 证书验证")
	}
	if d.Aid != "" && d.Aid != "0" {
		return Node{}, errors.New("仅支持 VMess AEAD（alterId 为 0）")
	}
	p, e := strconv.Atoi(d.Port.String())
	if e != nil {
		return Node{}, errLink
	}
	n := Node{Kind: "vmess", Name: d.PS, Host: d.Add, Port: p, Secret: d.ID, Network: strings.ToLower(d.Net), SNI: d.SNI, ClientFP: d.FP, Cipher: d.Scy, ALPN: d.ALPN, Flow: d.Flow}
	if label != "" {
		n.Name, e = decodePart(label)
		if e != nil {
			return Node{}, errLink
		}
	}
	switch d.TLS {
	case "tls":
		n.TLS = true
	case "", "none":
	default:
		return Node{}, errLink
	}
	if n.Network == "" {
		n.Network = "tcp"
	}
	if n.Network == "grpc" {
		n.ServiceName, n.Authority = d.ServiceName, d.Authority
		if n.ServiceName == "" {
			n.ServiceName = d.Path
		}
		if n.Authority == "" {
			n.Authority = d.Host
		}
		switch d.Type {
		case "multi":
			n.MultiMode = true
		case "", "none", "gun":
		default:
			return Node{}, errLink
		}
	} else {
		if d.Type != "" && d.Type != "none" {
			return Node{}, errors.New("不支持此 VMess 伪装类型")
		}
		if n.Network == "ws" || n.Network == "httpupgrade" {
			n.WSHost, n.Path = d.Host, d.Path
		}
	}
	return n, nil
}

func (n Node) validateTransport() error {
	if strings.IndexFunc(n.Name+n.WSHost+n.Path+n.ServiceName+n.Authority+n.ALPN+n.SpiderX+n.Secret, unicode.IsControl) >= 0 {
		return errLink
	}
	if n.ECH != "" {
		if !n.TLS {
			return errors.New("ECH 需要 TLS")
		}
		if strings.Contains(n.ECH, "://") {
			host, resolver, found := strings.Cut(n.ECH, "+")
			if !found {
				resolver = host
			} else if !validHost(host) {
				return errors.New("ECH 查询域名无效")
			}
			if !validSubURL(resolver) || strings.Contains(resolver, "+") {
				return errors.New("ECH 查询需要有效的 HTTPS DNS 地址")
			}
		} else if _, err := base64.StdEncoding.DecodeString(n.ECH); err != nil {
			return errors.New("ECH 配置编码无效")
		}
	}
	if n.XHTTPMode != "" && (n.Network != "xhttp" || (n.XHTTPMode != "auto" && n.XHTTPMode != "stream-up" && n.XHTTPMode != "stream-one" && n.XHTTPMode != "packet-up")) {
		return errors.New("XHTTP 模式无效")
	}
	switch n.Network {
	case "ws", "httpupgrade", "xhttp":
		if n.Path != "" && !strings.HasPrefix(n.Path, "/") {
			return errors.New("传输路径必须以 / 开头")
		}
	case "tcp", "grpc":
	default:
		return errors.New("仅支持 TCP、WebSocket、gRPC 或 HTTPUpgrade")
	}
	if n.Network != "grpc" && (n.MultiMode || n.ServiceName != "" || n.Authority != "") {
		return errors.New("服务名和模式仅用于 gRPC")
	}
	if n.Flow != "" && (n.Kind != "vless" || n.Flow != "xtls-rprx-vision" || n.Network != "tcp" || !n.TLS && n.PublicKey == "") {
		return errors.New("Vision 需要 VLESS + TCP，并启用 TLS 或 REALITY")
	}
	if n.PublicKey != "" {
		key, e := base64.RawURLEncoding.DecodeString(n.PublicKey)
		_, he := hex.DecodeString(n.ShortID)
		if n.Kind != "vless" && n.Kind != "trojan" || n.TLS || n.Network != "tcp" && n.Network != "grpc" || n.SNI == "" || e != nil || len(key) != 32 || len(n.ShortID) > 16 || he != nil || n.ClientFP == "" || n.ALPN != "" {
			return errors.New("请检查 REALITY 的 TCP/gRPC、SNI、32 字节公钥、指纹和十六进制短 ID")
		}
		u, e := url.Parse(n.SpiderX)
		if e != nil || n.SpiderX != "" && (!strings.HasPrefix(n.SpiderX, "/") || u.RawQuery != "") {
			return errors.New("SpiderX 仅支持不含查询参数的路径")
		}
	} else if n.ShortID != "" || n.SpiderX != "" {
		return errors.New("请填写 REALITY 公钥")
	}
	if n.ClientFP != "" && (xtls.GetFingerprint(strings.ToLower(n.ClientFP)) == nil || strings.EqualFold(n.ClientFP, "unsafe")) {
		return errors.New("不支持该客户端指纹")
	}
	if n.ALPN != "" {
		for _, p := range strings.Split(n.ALPN, ",") {
			if p != "h2" && p != "http/1.1" && p != "h3" {
				return errors.New("不支持该 ALPN")
			}
		}
	}
	switch n.Kind {
	case "vmess":
		switch n.Cipher {
		case "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero":
		default:
			return errors.New("VMess 加密方式无效")
		}
	case "shadowsocks":
		if n.Network != "tcp" || n.TLS {
			return errors.New("Shadowsocks 仅支持原生 TCP")
		}
		switch n.Cipher {
		case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "chacha20-poly1305", "xchacha20-ietf-poly1305", "xchacha20-poly1305":
		case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
			size := 32
			if n.Cipher == "2022-blake3-aes-128-gcm" {
				size = 16
			}
			for _, part := range strings.Split(n.Secret, ":") {
				b, e := base64.StdEncoding.DecodeString(part)
				if e != nil || len(b) != size {
					return errors.New("Shadowsocks 2022 密钥长度或编码错误")
				}
			}
		default:
			return errors.New("不支持此 Shadowsocks 加密方式")
		}
	}
	return nil
}
