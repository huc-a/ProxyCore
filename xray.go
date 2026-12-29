package main

import (
	"context"
	"encoding/json"
	"errors"
	_ "github.com/xtls/xray-core/proxy/shadowsocks"
	_ "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	"net"
	"strings"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/json"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)

// No Xray listeners or files. Use the embedded library for this one outbound.
func xrayOutbound(n Node) (upstream, error) {
	type obj = map[string]any
	server := obj{"address": n.Host, "port": n.Port}
	settings := obj{}
	switch n.Kind {
	case "vmess":
		server["users"] = []obj{{"id": n.Secret, "security": n.Cipher}}
		settings = obj{"vnext": []obj{server}}
	case "vless":
		server["users"] = []obj{{"id": n.Secret, "encryption": "none", "flow": n.Flow}}
		settings["vnext"] = []obj{server}
	default:
		if n.Kind == "shadowsocks" {
			server["method"] = n.Cipher
		}
		server["password"] = n.Secret
		settings["servers"] = []obj{server}
	}
	stream := obj{"network": n.Network}
	switch n.Network {
	case "ws", "httpupgrade":
		stream[n.Network+"Settings"] = obj{"path": n.Path, "host": n.WSHost}
	case "xhttp":
		stream["xhttpSettings"] = obj{"host": n.WSHost, "path": n.Path, "mode": n.XHTTPMode}
	case "grpc":
		stream["grpcSettings"] = obj{"serviceName": n.ServiceName, "authority": n.Authority, "multiMode": n.MultiMode}
	}
	if n.PublicKey != "" {
		stream["security"] = "reality"
		stream["realitySettings"] = obj{"serverName": n.SNI, "fingerprint": n.ClientFP, "publicKey": n.PublicKey, "shortId": n.ShortID, "spiderX": n.SpiderX}
	} else if n.TLS {
		sni := n.SNI
		if sni == "" {
			sni = n.Host
		}
		stream["security"] = "tls"
		tls := obj{"serverName": sni, "fingerprint": n.ClientFP}
		if n.ECH != "" {
			tls["echConfigList"] = n.ECH
		}
		if n.ALPN != "" {
			tls["alpn"] = strings.Split(n.ALPN, ",")
		}
		stream["tlsSettings"] = tls
	}
	raw, err := json.Marshal(obj{"log": obj{"loglevel": "none"}, "outbounds": []obj{{"protocol": n.Kind, "settings": settings, "streamSettings": stream}}})
	if err != nil {
		return upstream{}, err
	}
	instance, err := core.StartInstance("json", raw)
	if err != nil {
		return upstream{}, errors.New("Xray 无法初始化，请核对节点传输和凭据")
	}
	return upstream{close: instance.Close, dial: func(ctx context.Context, addr string) (net.Conn, error) {
		dest, err := xnet.ParseDestination("tcp:" + addr)
		if err != nil {
			return nil, err
		}
		return core.Dial(ctx, instance, dest)
	}}, nil
}
