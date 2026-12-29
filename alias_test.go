package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestAliasesOnRunningRoute(t *testing.T) {
	a := testDesktop(t)
	feed, e := parseFeed("trojan://demo@server.example#Origin")
	if e != nil {
		t.Fatal(e)
	}
	a.lib.mergeFeed("Feed", feed)
	exit := Node{Name: "Exit", Kind: "socks5", Host: "127.0.0.1", Port: 1080}
	if e = a.SaveNode(exit, false); e != nil {
		t.Fatal(e)
	}
	r := Route{Port: 12801, Entry: "Origin", Exit: "Exit"}
	if e = a.SaveRoute(0, r); e != nil {
		t.Fatal(e)
	}
	if e = a.SaveRoute(0, Route{Port: 12802, Entry: r.Entry, Alias: " Other "}); e != nil {
		t.Fatal(e)
	}
	live, e := listen(t.Context(), 0, a.lib.node(r.Entry), exit)
	if e != nil {
		t.Fatal(e)
	}
	a.running[r.Port] = live
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.checks = map[int]*checkJob{r.Port: {route: r, cancel: cancel, result: CheckResult{Busy: true, Message: "检测中"}}}
	if e = a.SaveNames(r.Port, "  办公浏览器  ", map[string]string{r.Entry: " 入口一 ", r.Exit: "住宅 A"}); e != nil {
		t.Fatal(e)
	}
	v, e := a.State()
	if e != nil || v.Routes[0].Alias != "办公浏览器" || v.Routes[1].Alias != "Other" || !v.Routes[0].Running || v.Routes[0].RestartNeeded || a.running[r.Port] != live || ctx.Err() != nil || !v.Routes[0].Check.Busy {
		t.Fatal("renaming interrupted a running route", e)
	}
	if a.lib.node(r.Entry).Alias != "入口一" || a.lib.node(r.Exit).Alias != "住宅 A" || a.lib.Routes[1].Entry != r.Entry {
		t.Fatal("node references changed")
	}
	if _, p, e := planLinks(a.lib, "trojan://demo@server.example#Another", ""); e != nil || p.Duplicates != 1 {
		t.Fatal("alias changed duplicate detection")
	}
	if e = a.SaveNames(r.Port, "Invalid", map[string]string{r.Entry: strings.Repeat("长", 49)}); e == nil || a.lib.Routes[0].Alias != "办公浏览器" {
		t.Fatal("invalid changes must be atomic")
	}
	if e = a.SaveNames(9999, "oops", nil); e == nil {
		t.Fatal("accepted nonexistent port")
	}
	path := filepath.Join(t.TempDir(), "alias.db")
	var db store
	if _, e = db.open(path); e != nil {
		t.Fatal(e)
	}
	if e = db.save(a.lib); e != nil {
		t.Fatal(e)
	}
	db.db.Close()
	saved, e := db.open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer db.db.Close()
	if saved.node(r.Exit).Alias != "住宅 A" || saved.Routes[0].Alias != "办公浏览器" {
		t.Fatal("aliases lost on reopen")
	}
	changed, e := parseFeed("trojan://updated@server.example#Origin")
	if e != nil {
		t.Fatal(e)
	}
	saved.mergeFeed("Feed", changed)
	if saved.node(r.Entry).Alias != "入口一" || saved.node(r.Entry).Secret != "updated" {
		t.Fatal("subscription refresh lost alias")
	}
	if e = a.commit(saved); e != nil || ctx.Err() == nil {
		t.Fatal("actual connection change should cancel old check", e)
	}
	if e = a.SaveNames(0, "", map[string]string{r.Exit: ""}); e != nil {
		t.Fatal(e)
	}
	if e = a.SaveNames(r.Port, "  ", map[string]string{r.Entry: ""}); e != nil || a.lib.Routes[0] != r || a.lib.node(r.Exit).Alias != "" || a.lib.node(r.Entry).Alias != "" {
		t.Fatal("clear aliases", e)
	}
}
