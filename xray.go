package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"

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
	if n.Kind == "vless" {
		server["users"] = []obj{{"id": n.Secret, "encryption": "none"}}
		settings["vnext"] = []obj{server}
	} else {
		server["password"] = n.Secret
		settings["servers"] = []obj{server}
	}
	stream := obj{"network": n.Network}
	if n.Network == "ws" {
		stream["wsSettings"] = obj{"path": n.Path, "host": n.WSHost}
	}
	if n.TLS {
		sni := n.SNI
		if sni == "" {
			sni = n.Host
		}
		stream["security"] = "tls"
		stream["tlsSettings"] = obj{"serverName": sni, "fingerprint": n.ClientFP}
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
