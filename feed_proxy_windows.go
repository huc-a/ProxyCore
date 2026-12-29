package main

import (
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/http/httpproxy"
	"golang.org/x/sys/windows/registry"
)

// Read manual Windows proxy settings per download so changes apply without restart.
func feedTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	cfg := httpproxy.FromEnvironment()
	if cfg.HTTPSProxy != "" {
		return tr
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return tr
	}
	defer k.Close()
	enabled, _, _ := k.GetIntegerValue("ProxyEnable")
	if enabled == 0 {
		return tr
	}
	server, _, _ := k.GetStringValue("ProxyServer")
	if strings.Contains(server, "=") {
		items := strings.Split(server, ";")
		server = ""
		for _, item := range items {
			kind, address, ok := strings.Cut(strings.TrimSpace(item), "=")
			if ok && strings.EqualFold(kind, "https") {
				server = address
				break
			}
		}
	}
	if strings.TrimSpace(server) == "" {
		return tr
	}
	cfg.HTTPSProxy = strings.TrimSpace(server)
	bypass, _, _ := k.GetStringValue("ProxyOverride")
	local := false
	for _, host := range strings.Split(bypass, ";") {
		host = strings.TrimSpace(host)
		if strings.EqualFold(host, "<local>") {
			local = true
		} else if host != "" {
			cfg.NoProxy += "," + host
		}
	}
	resolve := cfg.ProxyFunc()
	tr.Proxy = func(r *http.Request) (*url.URL, error) {
		if local && !strings.ContainsAny(r.URL.Hostname(), ".:") {
			return nil, nil
		}
		return resolve(r.URL)
	}
	return tr
}
