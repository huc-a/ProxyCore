package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testDesktop(t *testing.T) *App {
	t.Helper()
	a := &App{ctx: t.Context(), running: map[int]*listener{}, starting: map[int]bool{}}
	var e error
	a.lib, e = a.store.open(filepath.Join(t.TempDir(), "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(a.shutdown)
	return a
}
func TestPrivateKeyAuth(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	n, calls := mockSSH(t, k)
	a := testDesktop(t)
	block, e := ssh.MarshalPrivateKeyWithPassphrase(key, "local", []byte("test-secret"))
	if e != nil {
		t.Fatal(e)
	}
	n.KeyAuth = true
	n.Secret = string(pem.EncodeToMemory(block))
	n.Passphrase = "wrong"
	if a.SaveNode(n, false) == nil {
		t.Fatal("wrong passphrase accepted")
	}
	n.Passphrase = "test-secret"
	if e = a.SaveNode(n, false); e != nil {
		t.Fatal(e)
	}
	stored := a.lib.node(n.Name)
	if stored.Passphrase != "" || stored.Secret != "" || stored.PrivateKey == "" {
		t.Fatal("retained passphrase")
	}
	v, _ := a.State()
	if !v.Nodes[0].KeyAuth || v.Nodes[0].Secret != "" || v.Nodes[0].Passphrase != "" || v.Nodes[0].PrivateKey != "" {
		t.Fatal("unredacted key")
	}
	if e = a.SaveNode(v.Nodes[0], true); e != nil {
		t.Fatal(e)
	}
	bad := stored
	bad.Fingerprint += "x"
	if _, _, e = sshConnect(t.Context(), bad, false); e != errSSHIdentity || calls.Load() != 0 {
		t.Fatal("host check failed")
	}
	client, _, e := sshConnect(t.Context(), stored, false)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if calls.Load() == 0 {
		t.Fatal("key not used")
	}
	file := filepath.Join(t.TempDir(), "key.db")
	var db store
	if _, e = db.open(file); e != nil {
		t.Fatal(e)
	}
	if e = db.save(a.lib); e != nil {
		t.Fatal(e)
	}
	db.db.Close()
	data, _ := os.ReadFile(file)
	if strings.Contains(string(data), "PRIVATE KEY") {
		t.Fatal("key material written in plaintext")
	}
	l, e := db.open(file)
	if e != nil || l.Nodes[0] != stored {
		t.Fatal("key persistence", e)
	}
	db.db.Close()
}

func TestProtocolLinks(t *testing.T) {
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	vmess := "vmess://" + b64(`{"add":"server.example","id":"11111111-2222-4333-8444-555555555555","port":"443","net":"grpc","type":"multi","tls":"tls","path":"echo","aid":"0","ps":"vm"}`)
	ss := "ss://" + b64("aes-128-gcm:demo:pass") + "@server.example:8443#ss"
	ssLegacy := "ss://" + b64("aes-128-gcm:demo:pass@server.example:8443")
	vless := strings.Split(exampleNode, "?")[0] + "?security=reality&pbk=" + strings.Repeat("A", 42) + "E&sid=1234&spx=%2F&flow=xtls-rprx-vision&sni=front.example"
	trojan := "trojan://demo@server.example?type=httpupgrade&host=edge.example&path=%2Fs"
	grpc := "trojan://demo@server.example?type=grpc&serviceName=test&mode=gun&authority=edge.example"
	input := strings.Join([]string{vmess, ss, ssLegacy, vless, trojan, grpc}, "\n")
	l, p, e := planLinks(Library{}, input, "")
	if e != nil || p.Added != 5 || p.Duplicates != 1 || p.Invalid != 0 {
		t.Fatalf("mapping %+v %v", p, e)
	}
	ns := l.Nodes
	if ns[0].ServiceName != "echo" || !ns[0].MultiMode || ns[1].Secret != "demo:pass" || ns[2].ClientFP != "chrome" || ns[2].ShortID != "1234" || ns[3].Path != "/s" || ns[4].Authority != "edge.example" {
		t.Fatal("transport fields missing")
	}
	f, e := parseFeed(b64(input))
	if e != nil || len(f.nodes) != 5 {
		t.Fatal("base64 feed", e)
	}
	for _, bad := range []string{ss + "\n!", strings.Replace(ss, "#ss", "?plugin=other", 1), vless + "&type=ws", strings.Replace(vless, "sid=1234", "sid=123", 1), grpc + "&flow=xtls-rprx-vision", trojan + "&allowInsecure=true"} {
		if _, e := parseLink(bad, ""); e == nil {
			t.Error("accepted incompatible settings")
		}
	}
}
func TestYAMLFeed(t *testing.T) {
	f, e := parseFeed(`proxies:
 - name: Example
   type: vless
   server: edge.example
   port: 443
   uuid: 11111111-2222-4333-8444-555555555555
   tls: true
   servername: test.example
   network: grpc
   grpc-opts: {grpc-service-name: myservice}
   reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE, short-id: "00ab"}
 - {name: other, type: ss, server: s.example, port: 8000, cipher: aes-128-gcm, password: demo}
 - {name: ignored, type: unsupported, port: invalid}
`)
	if e != nil || len(f.nodes) != 2 || f.skipped != 1 || f.nodes[0].ServiceName != "myservice" || f.nodes[0].ShortID != "00ab" {
		t.Fatal("YAML feed", e, len(f.nodes), f.skipped)
	}
}

func TestFeedLifecycle(t *testing.T) {
	var body atomic.Value
	body.Store("trojan://one@host.example#Test\ntrojan://aaa@b.example#B")
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body.Load().(string)) }))
	defer ts.Close()
	prev := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	defer func() { http.DefaultTransport = prev }()
	a := testDesktop(t)
	if _, e := a.ImportLinks("trojan://mine@manual.example#Test", ""); e != nil {
		t.Fatal(e)
	}
	if a.SaveSubscription("feed", "http://host.example", 1, false) == nil {
		t.Fatal("insecure url accepted")
	}
	if e := a.SaveSubscription("feed", ts.URL+"/token-secret", 1, false); e != nil {
		t.Fatal(e)
	}
	r := Route{Entry: "Test (2)", Port: 12890}
	if e := a.SaveRoute(0, r); e != nil {
		t.Fatal(e)
	}
	prevNode := a.lib.node(r.Entry)
	if prevNode.Source != "feed" {
		t.Fatal("overwrote manual node")
	}
	live, e := listen(t.Context(), 0, prevNode, Node{})
	if e != nil {
		t.Fatal(e)
	}
	a.running[r.Port] = live
	body.Store("broken")
	if e := a.RefreshSubscription("feed"); e == nil || a.lib.node(r.Entry) != prevNode || len(a.lib.Nodes) != 3 {
		t.Fatal("failed refresh not atomic")
	}
	body.Store("trojan://changed@new.example#Test")
	a.lib.Subscriptions[0].Attempt = time.Now().Add(-2 * time.Hour).Unix()
	a.startSubscriptions()
	deadline := time.Now().Add(4 * time.Second)
	for {
		a.mu.Lock()
		ok := a.lib.node(r.Entry).Host == "new.example"
		a.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("automatic refresh timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
	v, _ := a.State()
	b, _ := json.Marshal(v)
	if !v.Routes[0].RestartNeeded || live.entry != prevNode {
		t.Fatal("running subscription changed unexpectedly")
	}
	if err := a.Stop(r.Port); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "token-secret") || len(v.Nodes) != 2 || v.Subscriptions[0].Count != 1 {
		t.Fatal("subscription redaction or sync")
	}
	if e := a.SaveSubscription("feed", "", 0, true); e != nil {
		t.Fatal(e)
	}
	if a.lib.Subscriptions[0].due(time.Now().Add(24 * time.Hour)) {
		t.Fatal("manual feed scheduled")
	}
	body.Store("trojan://foo@c.example#C")
	if e := a.RefreshSubscription("feed"); e != nil || a.lib.node(r.Entry).Host != "new.example" {
		t.Fatal("lost referenced node", e)
	}
	if e := a.RemoveSubscription("feed", false); e != nil || len(a.lib.Nodes) != 2 || a.lib.node(r.Entry).Source != "" || a.lib.node("Test").Secret != "mine" {
		t.Fatal("unsafe subscription removal", e)
	}
}
