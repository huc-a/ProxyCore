package main

import (
	"errors"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

type nodeFeed struct {
	nodes   []Node
	skipped int
}
type feedNode struct {
	Type, Server, Password, UUID, Servername, SNI, Network, Flow string
	Port                                                         int
	TLS                                                          bool
	Skip                                                         bool   `yaml:"skip-cert-verify"`
	Client                                                       string `yaml:"client-fingerprint"`
	WS                                                           struct {
		Path    string
		Headers map[string]string
	} `yaml:"ws-opts"`
	Name, Cipher, Plugin string
	AlterID              int `yaml:"alterId"`
	ALPN                 []string
	Reality              *struct {
		PublicKey string `yaml:"public-key"`
		ShortID   string `yaml:"short-id"`
		SpiderX   string `yaml:"spider-x"`
	} `yaml:"reality-opts"`
	GRPC struct {
		Service string `yaml:"grpc-service-name"`
	} `yaml:"grpc-opts"`
	Upgrade struct{ Host, Path string } `yaml:"http-upgrade-opts"`
	Dialer  string                      `yaml:"dialer-proxy"`
}

func (o feedNode) node() (Node, error) {
	if o.Plugin != "" || o.Skip || o.Dialer != "" || o.AlterID != 0 {
		return Node{}, errLink
	}
	n := Node{Name: o.Name, Kind: o.Type, Host: o.Server, Port: o.Port, Network: o.Network, TLS: o.TLS, Secret: o.Password,
		Cipher: o.Cipher, Flow: o.Flow, SNI: o.Servername, ClientFP: o.Client, ALPN: strings.Join(o.ALPN, ",")}
	if n.SNI == "" {
		n.SNI = o.SNI
	}
	switch n.Kind {
	case "ss":
		n.Kind = "shadowsocks"
	case "vmess", "vless":
		n.Secret = o.UUID
	case "trojan":
		n.TLS = true
	default:
		return Node{}, errLink
	}
	if n.Network == "" {
		n.Network = "tcp"
	}
	if o.Reality != nil {
		if o.Reality.PublicKey == "" {
			return Node{}, errLink
		}
		n.TLS = false
		n.PublicKey, n.ShortID, n.SpiderX = o.Reality.PublicKey, o.Reality.ShortID, o.Reality.SpiderX
	}
	switch n.Network {
	case "grpc":
		n.ServiceName = o.GRPC.Service
	case "ws":
		n.Path = o.WS.Path
		for k, v := range o.WS.Headers {
			if strings.EqualFold(k, "host") {
				n.WSHost = v
			}
		}
	case "httpupgrade", "http-upgrade":
		n.Network = "httpupgrade"
		n.WSHost, n.Path = o.Upgrade.Host, o.Upgrade.Path
	}
	return finishLink(n)
}

func parseFeed(raw string) (nodeFeed, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if !strings.Contains(raw, ":") {
		decoded, e := decode64(raw)
		if e != nil {
			return nodeFeed{}, errors.New("无法识别订阅内容")
		}
		raw = strings.TrimSpace(strings.TrimPrefix(decoded, "\ufeff"))
	}
	var f nodeFeed
	seen := map[Node]bool{}
	names := map[string]bool{}
	add := func(n Node, e error) {
		if e != nil || n.Kind == "ssh" || n.residential() {
			f.skipped++
			return
		}
		id := identity(n)
		if seen[id] {
			return
		}
		seen[id] = true
		base := n.Name
		for i := 2; names[n.Name]; i++ {
			n.Name = fmt.Sprintf("%s (%d)", base, i)
		}
		names[n.Name] = true
		f.nodes = append(f.nodes, n)
	}
	tooMany := errors.New("每个订阅最多支持 2000 条记录")
	if strings.Contains(raw, "proxies:") || strings.HasPrefix(raw, "{") {
		var doc struct{ Proxies []yaml.Node }
		if yaml.Unmarshal([]byte(raw), &doc) != nil {
			return nodeFeed{}, errors.New("无法识别订阅 YAML")
		}
		if len(doc.Proxies) > 2000 {
			return nodeFeed{}, tooMany
		}
		for _, row := range doc.Proxies {
			var o feedNode
			if row.Decode(&o) != nil {
				f.skipped++
				continue
			}
			add(o.node())
		}
	} else {
		count := 0
		for line := range strings.SplitSeq(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			count++
			if count > 2000 {
				return nodeFeed{}, tooMany
			}
			add(parseLink(line, ""))
		}
	}
	if len(f.nodes) == 0 {
		return nodeFeed{}, errors.New("没有可用的订阅节点，现有配置已保留")
	}
	return f, nil
}
