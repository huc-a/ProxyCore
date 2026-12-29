package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"go.yaml.in/yaml/v3"
)

type legacyItem struct{ Name, Yaml string }
type legacyData struct {
	Fast, Res []legacyItem
	Combos    []struct {
		Kind, FastName, ResName string
		Port                    int
	}
}
type legacyNode struct {
	Type, Server, Username, Password, UUID, Servername, SNI, Network, Flow string
	Port                                                                   int
	TLS                                                                    bool
	Skip                                                                   bool   `yaml:"skip-cert-verify"`
	Client                                                                 string `yaml:"client-fingerprint"`
	WS                                                                     struct {
		Path    string
		Headers map[string]string
	} `yaml:"ws-opts"`
}
type Preview struct {
	Nodes, Routes, Strict int
	Ports                 []int
}

func migrate(data []byte, base int) (Library, Preview, error) {
	var old legacyData
	var l Library
	var v Preview
	invalid := errors.New("无法导入，请选择原工具的 tool-data.json，检查节点协议和端口")
	if json.Unmarshal(data, &old) != nil || len(old.Fast)+len(old.Res) == 0 || base < 1024 || base > 65535 {
		return l, v, invalid
	}
	for _, item := range append(old.Fast, old.Res...) {
		var parts []legacyNode
		if yaml.Unmarshal([]byte(item.Yaml), &parts) != nil || len(parts) != 1 {
			return l, v, invalid
		}
		o := parts[0]
		if (o.Type != "vless" && o.Type != "trojan" && o.Type != "http" && o.Type != "socks5") || (o.Network != "" && o.Network != "ws" && o.Network != "tcp") || o.Flow != "" || strings.Contains(item.Yaml, "reality-opts:") || strings.Contains(item.Yaml, "dialer-proxy:") && (o.Type != "socks5" && o.Type != "http") {
			return l, v, errors.New("检测到不支持的协议参数，已取消整批导入")
		}
		n := Node{Name: item.Name, Kind: o.Type, Host: o.Server, Port: o.Port, User: o.Username, Secret: o.Password,
			Network: o.Network, TLS: o.TLS, ClientFP: o.Client, SNI: o.Servername, Path: o.WS.Path}
		if n.Kind == "vless" {
			n.Secret = o.UUID
		}
		if n.Kind == "http" && o.TLS {
			n.Kind = "https"
		}
		if n.SNI == "" {
			n.SNI = o.SNI
		}
		if n.Network == "" {
			n.Network = "tcp"
		}
		if o.Skip {
			v.Strict++
		}
		for k, val := range o.WS.Headers {
			if strings.EqualFold(k, "host") {
				n.WSHost = val
			}
		}
		l.Nodes = append(l.Nodes, n)
	}
	for i, c := range old.Combos {
		r := Route{Port: base + i, Entry: c.FastName}
		switch c.Kind {
		case "combo", "":
			r.Exit = c.ResName
			if r.Exit == "" {
				return l, v, invalid
			}
		case "fast-solo":
		case "res-solo":
			r.Entry = c.ResName
		default:
			return l, v, invalid
		}
		l.Routes = append(l.Routes, r)
		v.Ports = append(v.Ports, r.Port)
	}
	v.Nodes = len(l.Nodes)
	v.Routes = len(l.Routes)
	return l, v, l.validate()
}

func (a *App) PreviewImport(base int) (*Preview, error) {
	path, e := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "选择旧版 tool-data.json", Filters: []runtime.FileFilter{{DisplayName: "素材库", Pattern: "*.json"}}})
	if e != nil || path == "" {
		return nil, e
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errors.New("无法打开素材库")
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 4<<20))
	if e != nil {
		return nil, errors.New("读取失败")
	}
	lib, v, e := migrate(b, base)
	if e != nil {
		return nil, e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	merged := Library{Subscriptions: a.lib.Subscriptions, Nodes: append([]Node{}, a.lib.Nodes...), Routes: append([]Route{}, a.lib.Routes...)}
	merged.Nodes = append(merged.Nodes, lib.Nodes...)
	merged.Routes = append(merged.Routes, lib.Routes...)
	if e = merged.validate(); e != nil {
		return nil, e
	}
	a.pending = &merged
	return &v, nil
}

func (a *App) ConfirmImport(ok bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !ok {
		a.pending = nil
		return nil
	}
	if a.pending == nil {
		return errors.New("素材库已变动，请重新预览")
	}
	return a.commit(*a.pending)
}
