package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

const exampleNode = "vless://11111111-2222-4333-8444-555555555555@edge.example:443?encryption=none&security=tls&sni=front.example&fp=chrome&type=ws&host=front.example&path=%2Fnode%3Fed%3D32#US-Test%20Node"

func TestLinkRecognition(t *testing.T) {
	for _, test := range []struct {
		raw, mode string
		want      Node
	}{
		{exampleNode, "", Node{Name: "US-Test Node", Kind: "vless", Host: "edge.example", Port: 443, Secret: "11111111-2222-4333-8444-555555555555", TLS: true, Network: "ws", SNI: "front.example", WSHost: "front.example", ClientFP: "chrome", Path: "/node?ed=32"}},
		{"trojan://a%40b%3Ac@proxy.example:443?security=tls&type=tcp#A", "", Node{Name: "A", Kind: "trojan", Host: "proxy.example", Port: 443, Secret: "a@b:c", TLS: true, Network: "tcp"}},
		{"ssh://alice:p%3Ass@server.example#test", "", Node{Name: "test", Kind: "ssh", Host: "server.example", Port: 22, User: "alice", Secret: "p:ss"}},
		{"https://u%40dom:p%23ss%3A1@proxy.example#home", "socks5", Node{Name: "home", Kind: "https", Host: "proxy.example", Port: 443, User: "u@dom", Secret: "p#ss:1"}},
		{"socks5h://u:p%40x@[2001:db8::1]:8080#IPv6", "http", Node{Name: "IPv6", Kind: "socks5", Host: "2001:db8::1", Port: 8080, User: "u", Secret: "p@x"}},
		{"host.example:8080:abc:p@ss:word", "socks5", Node{Name: "SOCKS5 · host.example:8080", Kind: "socks5", Host: "host.example", Port: 8080, User: "abc", Secret: "p@ss:word"}},
		{"alice:test:1@127.0.0.1:8080", "http", Node{Name: "HTTP · 127.0.0.1:8080", Kind: "http", Host: "127.0.0.1", Port: 8080, User: "alice", Secret: "test:1"}},
		{"[::1]:1080:user:pwd", "socks5", Node{Name: "SOCKS5 · [::1]:1080", Kind: "socks5", Host: "::1", Port: 1080, User: "user", Secret: "pwd"}},
		{"socks5://proxy.example:1080:user:pw", "http", Node{Name: "SOCKS5 · proxy.example:1080", Kind: "socks5", Host: "proxy.example", Port: 1080, User: "user", Secret: "pw"}},
		{"proxy.example:1080", "socks5", Node{Name: "SOCKS5 · proxy.example:1080", Kind: "socks5", Host: "proxy.example", Port: 1080}},
	} {
		n, err := parseLink(test.raw, test.mode)
		if err != nil || n != test.want {
			t.Errorf("%s unexpected mapping: %v", test.want.Name, err)
		}
	}
}
func TestLinkPlanAndStore(t *testing.T) {
	a := App{}
	var err error
	a.lib, err = a.store.open(filepath.Join(t.TempDir(), "links.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.store.db.Close()
	raw := exampleNode + "\n" + strings.Replace(exampleNode, "edge.example", "edge2.example", 1) + "\n" + exampleNode + "\n"
	p, err := a.PreviewLinks(raw, "")
	if err != nil || p.Added != 2 || p.Duplicates != 1 || p.Rows[1].Name != "US-Test Node (2)" || len(a.lib.Nodes) != 0 {
		t.Fatal("preview not consistent", err)
	}
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), "11111111-2222") {
		t.Fatal("secret in preview")
	}
	if _, err = a.ImportLinks(raw+"bad input", ""); err == nil || len(a.lib.Nodes) != 0 {
		t.Fatal("partial import")
	}
	if _, err = a.ImportLinks(raw, ""); err != nil {
		t.Fatal(err)
	}
	if err = a.SaveRoute(0, Route{Port: 12806, Entry: "US-Test Node"}); err != nil {
		t.Fatal(err)
	}
	p, err = a.PreviewLinks(exampleNode, "")
	if err != nil || p.Duplicates != 1 || len(p.Rows[0].Ports) != 1 || p.Rows[0].Ports[0] != 12806 {
		t.Fatal("duplicate route association")
	}
	p, err = a.ImportLinks("socks5://u:fakepw@home.example:8000#one\nhttps://home.example:8443#two", "socks5")
	if err != nil || p.Added != 2 || a.lib.Nodes[2].Secret != "fakepw" {
		t.Fatal("proxy import", err)
	}
	b, _ = json.Marshal(p)
	if strings.Contains(string(b), "fakepw") {
		t.Fatal("leaked credential")
	}
}
func TestRejectInvalidLinks(t *testing.T) {
	for _, s := range []string{"vless://bad@host:443", "trojan://demo@host?security=reality", "trojan://demo@host?type=grpc&mode=bogus", "trojan://demo@host?allowInsecure=1", "trojan://demo@host?type=ws&path=%0A", "socks5://u:fakepw@host:0", "http://host:99999", "u:fakepw@host:", "https://host/file", "socks5://u:fakepw@host:invalid", "ss://unsupported", "socks5://u:fakepw@h?query=test"} {
		if _, err := parseLink(s, "socks5"); err == nil || strings.Contains(err.Error(), "fakepw") {
			t.Error("accepted invalid link or leaked credentials")
		}
	}
	if _, p, _ := planLinks(Library{}, exampleNode, "socks5"); p.Invalid != 1 {
		t.Fatal("wrong category")
	}
	if _, p, _ := planLinks(Library{}, "ssh://user:pw@ssh.example", ""); !p.Rows[0].VerifySSH || len(p.Rows) != 1 || p.Added != 0 {
		t.Fatal("SSH should require confirmation")
	}
}
