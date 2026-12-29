package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
)

type Subscription struct {
	Name, URL, ECHResolver string
	Hours                  int
	Attempt, Success       int64
	Status                 string
}

type SubscriptionView struct {
	Name, Domain, Last, Status, ECHResolver string
	Hours, Count                            int
	Updating                                bool
}

func (a *App) subscriptionViews() []SubscriptionView {
	views := []SubscriptionView{}
	counts := map[string]int{}
	for _, n := range a.lib.Nodes {
		counts[n.Source]++
	}
	for _, s := range a.lib.Subscriptions {
		v := SubscriptionView{Name: s.Name, ECHResolver: s.ECHResolver, Hours: s.Hours, Count: counts[s.Name], Status: s.Status, Updating: a.updating[s.Name]}
		if u, e := url.Parse(s.URL); e == nil {
			v.Domain = u.Hostname()
		}
		if s.Success != 0 {
			v.Last = time.Unix(s.Success, 0).Format("2006-01-02 15:04")
		}
		views = append(views, v)
	}
	return views
}

func (l Library) subIndex(name string) int {
	return slices.IndexFunc(l.Subscriptions, func(s Subscription) bool { return s.Name == name })
}

func (a *App) startSubscriptions() {
	a.subCtx, a.subCancel = context.WithCancel(a.ctx)
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			a.mu.Lock()
			list := slices.Clone(a.lib.Subscriptions)
			a.mu.Unlock()
			for _, s := range list {
				if a.subCtx.Err() != nil {
					return
				}
				if s.due(time.Now()) {
					_ = a.syncSubscription(s, false, true)
				}
			}
			select {
			case <-a.subCtx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (s Subscription) due(now time.Time) bool {
	if s.Hours <= 0 {
		return false
	}
	interval := time.Duration(s.Hours) * time.Hour
	if s.Attempt > s.Success || strings.HasPrefix(s.Status, "更新失败") {
		interval = 15 * time.Minute
	}
	return now.Sub(time.Unix(s.Attempt, 0)) >= interval
}

func (a *App) SaveSubscription(name, link string, hours int, edit bool) error {
	return a.SaveSubscriptionDNS(name, link, hours, edit, "")
}
func (a *App) SaveSubscriptionDNS(name, link string, hours int, edit bool, resolver string) error {
	resolver = strings.TrimSpace(resolver)
	if resolver != "" && (!validSubURL(resolver) || strings.Contains(resolver, "+")) {
		return errors.New("请填写有效的 HTTPS DNS 地址")
	}
	return a.syncSubscription(Subscription{ECHResolver: resolver, Name: strings.TrimSpace(name), URL: strings.TrimSpace(link), Hours: hours}, !edit, false)
}
func (a *App) RefreshSubscription(name string) error {
	return a.syncSubscription(Subscription{Name: name, Hours: -1}, false, false)
}
func (a *App) RemoveSubscription(name string, keep bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.lib
	i := l.subIndex(name)
	if i < 0 || a.updating[name] {
		return errors.New("订阅已移除或正在更新")
	}
	l.Subscriptions = slices.Delete(slices.Clone(l.Subscriptions), i, i+1)
	l.Nodes = slices.Clone(l.Nodes)
	l.Nodes = slices.DeleteFunc(l.Nodes, func(n Node) bool { return !keep && n.Source == name && !l.referenced(n.Name) })
	for j, n := range l.Nodes {
		if n.Source == name {
			l.Nodes[j].Source, l.Nodes[j].SourceName = "", ""
		}
	}
	return a.commit(l)
}
func (l Library) referenced(name string) bool {
	return slices.ContainsFunc(l.Routes, func(r Route) bool { return r.Entry == name || r.Exit == name })
}

func validSubURL(link string) bool {
	u, e := url.Parse(link)
	return e == nil && len(link) <= 8192 && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func (a *App) syncSubscription(s Subscription, create, scheduled bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.ready(); e != nil {
		return e
	}
	if s.Name == "" || len(s.Name) > 100 || strings.IndexFunc(s.Name, unicode.IsControl) >= 0 {
		return errors.New("请填写简短的订阅名称")
	}
	if a.updating[s.Name] {
		return errors.New("此订阅正在更新")
	}
	i := a.lib.subIndex(s.Name)
	if create && i >= 0 {
		return errors.New("订阅名称重复")
	}
	if !create {
		if i < 0 {
			return errors.New("订阅不存在")
		}
		old := a.lib.Subscriptions[i]
		if scheduled && old != s {
			return nil
		}
		if s.Hours == -1 {
			s = old
		} else if s.URL == "" && old.ECHResolver != s.ECHResolver {
			s.URL = old.URL
		} else if s.URL == "" {
			if s.Hours < 0 || s.Hours > 720 {
				return errors.New("更新周期应为 0 至 720 小时")
			}
			l := a.lib
			l.Subscriptions = slices.Clone(l.Subscriptions)
			l.Subscriptions[i].Hours = s.Hours
			return a.commit(l)
		}
	}
	if s.Hours < 0 || s.Hours > 720 || !validSubURL(s.URL) {
		return errors.New("请填写 HTTPS 订阅地址和 0 至 720 小时的周期")
	}
	for _, other := range a.lib.Subscriptions {
		if other.Name != s.Name && other.URL == s.URL {
			return errors.New("该订阅地址已添加")
		}
	}
	if a.updating == nil {
		a.updating = map[string]bool{}
	}
	a.updating[s.Name] = true
	ctx := a.subCtx
	if ctx == nil {
		ctx = a.ctx
	}
	a.workers.Add(1)
	a.mu.Unlock()
	feed, err := fetchFeed(ctx, s.URL)
	a.mu.Lock()
	defer a.workers.Done()
	delete(a.updating, s.Name)
	if e := a.ready(); e != nil {
		return e
	}
	l := a.lib
	i = l.subIndex(s.Name)
	l.Subscriptions = slices.Clone(l.Subscriptions)
	s.Attempt = time.Now().Unix()
	if err != nil {
		if i >= 0 && s.URL == l.Subscriptions[i].URL {
			l.Subscriptions[i].Attempt = s.Attempt
			l.Subscriptions[i].Status = "更新失败 · " + err.Error()
			if e := a.commit(l); e != nil {
				return e
			}
		}
		return err
	}
	for _, other := range l.Subscriptions {
		if other.Name != s.Name && other.URL == s.URL {
			return errors.New("该订阅地址已添加")
		}
	}
	for j, n := range feed.nodes {
		if s.ECHResolver != "" && strings.Contains(n.ECH, "://") {
			domain, _, found := strings.Cut(n.ECH, "+")
			if found {
				feed.nodes[j].ECH = domain + "+" + s.ECHResolver
			} else {
				feed.nodes[j].ECH = s.ECHResolver
			}
		}
	}
	s.Success = s.Attempt
	s.Status = l.mergeFeed(s.Name, feed)
	if create {
		l.Subscriptions = append(l.Subscriptions, s)
	} else {
		l.Subscriptions[i] = s
	}
	return a.commit(l)
}

func fetchFeed(ctx context.Context, link string) (nodeFeed, error) {
	transport := feedTransport()
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 4 || !validSubURL(r.URL.String()) {
			return errors.New("无效跳转")
		}
		r.Header.Del("Referer")
		return nil
	}}
	req, e := http.NewRequestWithContext(ctx, "GET", link, nil)
	if e != nil {
		return nodeFeed{}, errors.New("订阅链接格式错误")
	}
	req.Header.Set("User-Agent", "ProxyCore/0.4.9")
	resp, e := client.Do(req)
	if e != nil {
		return nodeFeed{}, errors.New("订阅请求失败，请检查网络、证书或链接")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nodeFeed{}, fmt.Errorf("订阅服务器返回 HTTP %d", resp.StatusCode)
	}
	const limit = 4 << 20
	b, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil || len(b) > limit {
		return nodeFeed{}, errors.New("下载失败或订阅超过 4 MB")
	}
	return parseFeed(string(b))
}

// Subscriptions own their own nodes. A local name stays stable across credential
// changes, so route references and unrelated manual nodes survive a refresh.
func (l *Library) mergeFeed(name string, f nodeFeed) string {
	old := map[string]Node{}
	taken := map[string]bool{}
	nodes := make([]Node, 0, len(l.Nodes)+len(f.nodes))
	for _, n := range l.Nodes {
		taken[n.Name] = true
		if n.Source == name {
			old[n.SourceName] = n
		} else {
			nodes = append(nodes, n)
		}
	}
	changed, added, kept := 0, 0, 0
	for _, n := range f.nodes {
		n.Source, n.SourceName = name, n.Name
		if prev, ok := old[n.SourceName]; ok {
			n.Name, n.Alias = prev.Name, prev.Alias
			delete(old, n.SourceName)
			if n != prev {
				changed++
			}
		} else {
			base := n.Name
			for i := 2; taken[n.Name]; i++ {
				n.Name = fmt.Sprintf("%s (%d)", base, i)
			}
			added++
		}
		taken[n.Name] = true
		nodes = append(nodes, n)
	}
	for _, n := range l.Nodes {
		if n.Source != name {
			continue
		}
		if _, missing := old[n.SourceName]; !missing {
			continue
		}
		if f.skipped > 0 || l.referenced(n.Name) {
			kept++
			nodes = append(nodes, n)
		}
	}
	l.Nodes = nodes
	status := fmt.Sprintf("新增 %d · 变更 %d", added, changed)
	if f.skipped > 0 {
		status += fmt.Sprintf(" · 跳过 %d", f.skipped)
	}
	if kept > 0 {
		status += fmt.Sprintf(" · 保留旧节点 %d", kept)
	}
	return status
}
