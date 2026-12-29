package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// LinkRow is deliberately separate from Node. The preview does not echo
// credentials, raw URLs, paths or query strings back to the UI.
type LinkRow struct {
	Line                                    int
	Name, Kind, Address, Transport, Problem string
	Duplicate, VerifySSH                    bool
	Ports                                   []int
}
type LinkReport struct {
	Rows                       []LinkRow
	Added, Duplicates, Invalid int
}

var errLink = errors.New("格式有误，请检查协议、地址和端口")

func proxyKind(kind string) bool { return kind == "socks5" || kind == "http" || kind == "https" }
func decodePart(part string) (string, error) {
	v, e := url.PathUnescape(part)
	if e != nil || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return "", errLink
	}
	return v, nil
}

func parseBare(s, kind string) (Node, error) {
	if !proxyKind(kind) {
		return Node{}, errors.New("请粘贴 VLESS、Trojan、VMess、SS 或 SSH 链接")
	}
	n := Node{Kind: kind}
	body, label, _ := strings.Cut(s, "#")
	name, e := decodePart(label)
	if e != nil {
		return Node{}, errLink
	}
	n.Name = name
	// Try host:port:user:password first so that a literal @ or : in the
	// password is not misinterpreted as a second address.
	start := 0
	if strings.HasPrefix(body, "[") {
		start = strings.Index(body, "]")
		if start < 0 {
			return Node{}, errLink
		}
	}
	fields := strings.SplitN(body[start:], ":", 4)
	if len(fields) == 4 {
		if _, err := strconv.ParseUint(fields[1], 10, 16); err == nil {
			body = body[:start] + fields[0] + ":" + fields[1]
			n.User = fields[2]
			n.Secret = fields[3]
		}
	}
	if at := strings.LastIndexByte(body, '@'); at >= 0 {
		var ok bool
		n.User, n.Secret, ok = strings.Cut(body[:at], ":")
		if !ok {
			return Node{}, errLink
		}
		body = body[at+1:]
	}
	host, p, e := net.SplitHostPort(body)
	if e != nil {
		return Node{}, errLink
	}
	n.Host = strings.ToLower(host)
	n.Port, e = strconv.Atoi(p)
	if e != nil {
		return Node{}, errLink
	}
	return n, nil
}

func parseLink(s, fallback string) (Node, error) {
	s = strings.TrimSpace(s)
	if len(s) > 8192 || s == "" || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return Node{}, errLink
	}
	var n Node
	var err error
	if !strings.Contains(s, "://") {
		n, err = parseBare(s, fallback)
	} else {
		scheme, rest, _ := strings.Cut(s, "://")
		scheme = strings.ToLower(scheme)
		if scheme == "socks" || scheme == "socks5h" {
			scheme = "socks5"
		}
		if scheme == "ss" {
			n, err = parseSS(rest)
		} else if scheme == "vmess" && !strings.Contains(rest, "@") {
			n, err = parseVMess(rest)
		} else if proxyKind(scheme) && !strings.Contains(rest, "@") && strings.Count(strings.SplitN(rest, "#", 2)[0], ":") >= 3 && !strings.HasPrefix(rest, "[") {
			n, err = parseBare(rest, scheme)
		} else {
			n, err = parseURI(s)
		}
	}
	if err != nil {
		return Node{}, err
	}
	return finishLink(n)
}
func finishLink(n Node) (Node, error) {
	n.Name = strings.TrimSpace(n.Name)
	if n.Network == "raw" {
		n.Network = "tcp"
	}
	if n.PublicKey != "" && n.ClientFP == "" {
		n.ClientFP = "chrome"
	}
	if n.Kind == "vmess" && n.Cipher == "" {
		n.Cipher = "auto"
	}
	if (n.Network == "httpupgrade" || n.Network == "ws") && n.Path == "" {
		n.Path = "/"
	}
	if n.Name == "" {
		n.Name = strings.ToUpper(n.Kind) + " · " + n.addr()
	}
	if n.Kind == "ssh" {
		if !validHost(n.Host) || n.Port < 1 || n.Port > 65535 || n.User == "" || len(n.Name) > 180 {
			return Node{}, errLink
		}
		// The actual save still requires a verified host key in SaveNode.
		return n, nil
	}
	if err := n.validate(); err != nil {
		return Node{}, err
	}
	return n, nil
}

func parseURI(raw string) (Node, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return Node{}, errLink
	}
	kind := strings.ToLower(u.Scheme)
	if kind == "socks" || kind == "socks5h" {
		kind = "socks5"
	}
	n := Node{Kind: kind, Name: u.Fragment, Host: strings.ToLower(u.Hostname())}
	for _, v := range []string{n.Name, u.User.Username(), u.RawQuery} {
		if !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return Node{}, errLink
		}
	}
	user := u.User.Username()
	pass, hasPass := u.User.Password()
	if strings.IndexFunc(pass, unicode.IsControl) >= 0 || !utf8.ValidString(pass) {
		return Node{}, errLink
	}
	n.Port = map[string]int{"socks5": 1080, "http": 80, "https": 443, "ssh": 22, "vless": 443, "trojan": 443, "vmess": 443}[kind]
	if u.Port() != "" {
		n.Port, e = strconv.Atoi(u.Port())
		if e != nil {
			return Node{}, errLink
		}
	}
	if proxyKind(kind) || kind == "ssh" {
		if u.RawQuery != "" || u.Path != "" && u.Path != "/" {
			return Node{}, errors.New("代理地址含多余路径或参数，请对密码中的特殊字符做 URL 编码")
		}
		n.User = user
		n.Secret = pass
		return n, nil
	}
	if kind != "vless" && kind != "trojan" && kind != "vmess" {
		return Node{}, errors.New("暂不支持该协议")
	}
	if u.Path != "" && u.Path != "/" || hasPass {
		return Node{}, errLink
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return Node{}, errLink
	}
	options := map[string]string{}
	for k, vals := range q {
		key := strings.ToLower(k)
		if _, ok := options[key]; ok || len(vals) != 1 || !utf8.ValidString(vals[0]) || strings.IndexFunc(vals[0], unicode.IsControl) >= 0 {
			return Node{}, errLink
		}
		switch key {
		case "type", "security", "encryption", "sni", "servername", "fp", "host", "path", "allowinsecure", "insecure", "flow", "headertype", "pbk", "sid", "spx", "servicename", "authority", "mode", "alpn", "scy", "ech":
		default:
			if vals[0] != "" {
				return Node{}, errors.New("链接包含尚未支持的附加参数，请核对传输配置")
			}
		}
		options[key] = vals[0]
	}
	for _, k := range []string{"allowinsecure", "insecure"} {
		if v := strings.ToLower(options[k]); v != "" && v != "false" && v != "0" {
			return Node{}, errors.New("不允许跳过 TLS 证书验证")
		}
	}
	if kind == "vmess" {
		n.Cipher = options["scy"]
		if n.Cipher == "" {
			n.Cipher = options["encryption"]
		}
	}
	if kind != "vmess" && options["encryption"] != "" && options["encryption"] != "none" || options["headertype"] != "" && options["headertype"] != "none" {
		return Node{}, errors.New("暂不支持该加密、伪装或流控参数")
	}
	n.Secret = user
	n.Network = strings.ToLower(options["type"])
	if n.Network == "" || n.Network == "raw" {
		n.Network = "tcp"
	}
	switch strings.ToLower(options["security"]) {
	case "":
		n.TLS = kind == "trojan"
	case "none":
		n.TLS = false
	case "tls":
		n.TLS = true
	case "reality":
		n.PublicKey = options["pbk"]
		if n.PublicKey == "" {
			return Node{}, errors.New("REALITY 缺少公钥 pbk")
		}
	default:
		return Node{}, errors.New("暂不支持该连接安全类型")
	}
	if n.PublicKey == "" && (options["pbk"] != "" || options["sid"] != "" || options["spx"] != "") {
		return Node{}, errors.New("REALITY 参数需要 security=reality")
	}
	n.Flow, n.ShortID, n.SpiderX, n.ALPN = options["flow"], options["sid"], options["spx"], options["alpn"]
	n.Authority, n.ServiceName = options["authority"], options["servicename"]
	n.ECH = options["ech"]
	if n.Network == "xhttp" {
		n.XHTTPMode = options["mode"]
	} else {
		switch options["mode"] {
		case "", "gun":
		case "multi":
			n.MultiMode = true
		default:
			return Node{}, errors.New("无效的 gRPC 模式")
		}
	}
	n.SNI = options["sni"]
	if n.SNI == "" {
		n.SNI = options["servername"]
	}
	n.ClientFP = options["fp"]
	n.WSHost = options["host"]
	n.Path = options["path"]
	if n.Network == "grpc" {
		if n.ServiceName == "" {
			n.ServiceName = n.Path
		}
		if n.Authority == "" {
			n.Authority = n.WSHost
		}
		n.WSHost, n.Path = "", ""
	} else if n.Network == "xhttp" || n.Network == "ws" || n.Network == "httpupgrade" {
		if n.Path == "" {
			n.Path = "/"
		}
		if !strings.HasPrefix(n.Path, "/") {
			return Node{}, errors.New("WebSocket 路径必须以 / 开头")
		}
	} else if n.WSHost != "" || n.Path != "" {
		return Node{}, errors.New("Host 和路径需要 WS 或 HTTPUpgrade 传输")
	}
	return n, nil
}

func identity(n Node) Node {
	n.Alias, n.Name, n.Source, n.SourceName = "", "", "", ""
	n.Host = strings.ToLower(n.Host)
	if n.residential() || n.Kind == "ssh" {
		return Node{Kind: n.Kind, Host: n.Host, Port: n.Port, User: n.User, Secret: n.Secret, KeyAuth: n.KeyAuth}
	}
	if n.Kind == "vless" || n.Kind == "vmess" {
		n.Secret = strings.ToLower(n.Secret)
	}
	if n.Network == "ws" && n.Path == "" {
		n.Path = "/"
	}
	if n.TLS && n.SNI == "" {
		n.SNI = n.Host
	}
	return n
}

func planLinks(l Library, text, fallback string) (Library, LinkReport, error) {
	if len(text) > 1<<20 {
		return l, LinkReport{}, errors.New("单次粘贴请控制在 1 MB 内")
	}
	result := LinkReport{Rows: []LinkRow{}}
	names := map[string]bool{}
	byConfig := map[Node]string{}
	for _, n := range l.Nodes {
		names[n.Name] = true
		byConfig[identity(n)] = n.Name
	}
	l.Nodes = append([]Node{}, l.Nodes...)
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(result.Rows) >= 500 {
			return l, LinkReport{}, errors.New("一次最多识别 500 条")
		}
		item := LinkRow{Line: i + 1, Ports: []int{}}
		n, err := parseLink(line, fallback)
		if err != nil {
			result.Invalid++
			item.Problem = err.Error()
		} else if n.residential() != proxyKind(fallback) {
			result.Invalid++
			if n.residential() {
				item.Problem = "请在住宅代理中粘贴"
			} else {
				item.Problem = "请在入口节点中粘贴"
			}
		} else {
			item.Address = n.addr()
			item.Kind = n.Kind
			if n.Network != "" {
				item.Transport = strings.ToUpper(n.Network)
				if n.PublicKey != "" {
					item.Transport += " + REALITY"
				} else if n.TLS {
					item.Transport += " + TLS"
				}
			}
			if n.Flow != "" {
				item.Transport += " + Vision"
			}
			key := identity(n)
			if existing, ok := byConfig[key]; ok {
				item.Name = existing
				item.Duplicate = true
				result.Duplicates++
				for _, r := range l.Routes {
					if r.Entry == existing || r.Exit == existing {
						item.Ports = append(item.Ports, r.Port)
					}
				}
			} else if n.Kind == "ssh" {
				item.Name = n.Name
				item.VerifySSH = true
				item.Problem = "请单独粘贴 SSH 链接并核对指纹"
				result.Invalid++
			} else {
				base := n.Name
				for j := 2; names[n.Name]; j++ {
					n.Name = fmt.Sprintf("%s (%d)", base, j)
				}
				if err := n.validate(); err != nil {
					return l, result, err
				}
				names[n.Name] = true
				byConfig[key] = n.Name
				item.Name = n.Name
				l.Nodes = append(l.Nodes, n)
				result.Added++
			}
		}
		result.Rows = append(result.Rows, item)
	}
	return l, result, nil
}
func (a *App) PreviewLinks(text, fallback string) (LinkReport, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, report, err := planLinks(a.lib, text, fallback)
	return report, err
}
func (a *App) ImportLinks(text, fallback string) (LinkReport, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	l, report, err := planLinks(a.lib, text, fallback)
	if err != nil {
		return report, err
	}
	if report.Invalid != 0 {
		return report, errors.New("请先修正标记的行，尚未保存任何内容")
	}
	if report.Added == 0 {
		return report, errors.New("没有需要新增的配置")
	}
	return report, a.commit(l)
}

// Only return the values supplied in the current SSH link. Never pull
// a password from the saved library for editing.
func (a *App) ReadSSHLink(text string) (Node, error) {
	n, err := parseLink(text, "")
	if err != nil || n.Kind != "ssh" {
		return Node{}, errLink
	}
	return n, nil
}
