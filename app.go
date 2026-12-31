package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
)

type App struct {
	ctx                           context.Context
	mu                            sync.Mutex
	store                         store
	lib                           Library
	running                       map[int]*listener
	restoreErrors                 map[int]string
	starting                      map[int]bool
	initError, closed, restarting bool
	nodeChecks                    map[string]*checkJob
	checks                        map[int]*checkJob
	checkSlots                    chan struct{}
	workers                       sync.WaitGroup
	subCtx                        context.Context
	subCancel                     context.CancelFunc
	updating                      map[string]bool
}
type RouteView struct {
	SelectedNode string
	Route
	Running, Starting, RestartNeeded bool
	Active, Failures                 int64
	Check                            CheckResult
	RestoreError                     string
	SSHStatus                        string
	Reconnects                       int
}
type View struct {
	NodeChecks    map[string]CheckResult
	Nodes         []Node
	Routes        []RouteView
	Subscriptions []SubscriptionView
}

func (a *App) ready() error {
	if a.closed || a.initError {
		return errors.New("本地数据无法读取，已阻止写入。请检查 Windows 帐户和数据库权限")
	}
	return nil
}

func (a *App) State() (View, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ready(); err != nil {
		return View{}, err
	}
	v := View{Nodes: []Node{}, Routes: []RouteView{}}
	v.NodeChecks = make(map[string]CheckResult, len(a.nodeChecks))
	for name, j := range a.nodeChecks {
		v.NodeChecks[name] = j.result
	}
	v.Subscriptions = a.subscriptionViews()
	for _, n := range a.lib.Nodes {
		n.Secret, n.Passphrase, n.PrivateKey = "", "", ""
		v.Nodes = append(v.Nodes, n)
	}
	for _, r := range a.lib.Routes {
		x := RouteView{Route: r, RestoreError: a.restoreErrors[r.Port], Starting: a.starting[r.Port]}
		if job := a.checks[r.Port]; job != nil {
			x.Check = job.result
		}
		if l := a.running[r.Port]; l != nil {
			if l.session != nil {
				x.SSHStatus, x.Reconnects = l.session.state()
			}
			x.Running = true
			if l.entry.Source != "" {
				x.RestartNeeded = identity(l.entry) != identity(a.lib.node(r.Entry))
			}
			if l.pool != nil {
				name, nodes := l.pool.status()
				x.SelectedNode = name
				for _, n := range nodes {
					if identity(n) != identity(a.lib.node(n.Name)) {
						x.RestartNeeded = true
						break
					}
				}
			}
			x.Active = l.active.Load()
			x.Failures = l.failures.Load()
		}
		v.Routes = append(v.Routes, x)
	}
	return v, nil
}

func (a *App) commit(l Library) error {
	if err := a.ready(); err != nil {
		return err
	}
	if err := l.validate(); err != nil {
		return err
	}
	if err := a.store.save(l); err != nil {
		return err
	}
	for p, j := range a.checks {
		if !l.sameCheckTarget(a.lib, j.route) {
			a.cancelCheck(p)
		}
	}
	for name, j := range a.nodeChecks {
		if identity(l.node(name)) != identity(a.lib.node(name)) {
			j.cancel()
			delete(a.nodeChecks, name)
		}
	}
	a.lib = l
	return nil
}

// Display names must not invalidate an active probe or its last result.
func (l Library) sameCheckTarget(previous Library, target Route) bool {
	target.Resume = false
	target.Alias = ""
	if !slices.ContainsFunc(l.Routes, func(r Route) bool { r.Resume = false; r.Alias = ""; return r == target }) {
		return false
	}
	for _, name := range append(append([]string{target.Entry, target.Exit}, members(target.Peers)...), members(target.Backups)...) {
		old, current := previous.node(name), l.node(name)
		old.Alias, current.Alias = "", ""
		if old != current {
			return false
		}
	}
	return true
}

// SaveNames edits only labels, including on active routes and managed nodes.
// The original node names remain the route keys and subscription identifiers.
func (a *App) SaveNames(port int, alias string, nodes map[string]string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.lib
	if port != 0 {
		i := slices.IndexFunc(l.Routes, func(r Route) bool { return r.Port == port })
		if i < 0 {
			return errors.New("端口已不存在，请刷新后重试")
		}
		l.Routes = slices.Clone(l.Routes)
		l.Routes[i].Alias = strings.TrimSpace(alias)
		for name := range nodes {
			if name != l.Routes[i].Entry && name != l.Routes[i].Exit {
				return errors.New("线路已变更，请重新打开")
			}
		}
	}
	l.Nodes = slices.Clone(l.Nodes)
	for name, value := range nodes {
		i := slices.IndexFunc(l.Nodes, func(n Node) bool { return n.Name == name })
		if i < 0 {
			return errors.New("节点已不存在，请刷新后重试")
		}
		l.Nodes[i].Alias = strings.TrimSpace(value)
	}
	return a.commit(l)
}

func (a *App) SaveNode(n Node, edit bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.lib
	l.Nodes = slices.Clone(l.Nodes)
	if n.Source != "" || n.SourceName != "" {
		return errors.New("订阅节点由订阅统一管理")
	}
	n.PrivateKey = ""
	if n.Secret == "" && n.Passphrase != "" {
		return errors.New("请同时导入私钥")
	}
	if n.Secret != "" {
		if err := n.prepareKey(); err != nil {
			return err
		}
	}
	if !edit {
		l.Nodes = append(l.Nodes, n)
		return a.commit(l)
	}
	for i, old := range l.Nodes {
		if old.Name != n.Name {
			continue
		}
		if old.Source != "" {
			return errors.New("请先移除订阅并保留节点，再手动修改")
		}
		if n.Kind != old.Kind {
			return errors.New("不能更改节点类型")
		}
		for _, r := range l.Routes {
			if r.uses(n.Name) && a.busy(r.Port) {
				return errors.New("请先停止使用此节点的端口")
			}
		}
		if n.Secret == "" && n.PrivateKey == "" {
			if connectionChanged(n, old) {
				if old.Secret != "" || old.PrivateKey != "" {
					return errors.New("连接信息变更，请重新填写凭据")
				}
			}
			n.Secret, n.PrivateKey = old.Secret, old.PrivateKey
		}
		n.Alias = old.Alias
		l.Nodes[i] = n
		return a.commit(l)
	}
	return errors.New("节点不存在")
}

// connectionChanged reports whether any field that affects how the node
// connects differs, ignoring identity, labels and the credentials themselves.
// Editing such a field without re-entering credentials is refused, so a
// saved secret is never silently reused against a different endpoint setup.
func connectionChanged(n, old Node) bool {
	n.Name, n.Alias, n.Source, n.SourceName = "", "", "", ""
	n.Secret, n.PrivateKey, n.Passphrase = "", "", ""
	old.Name, old.Alias, old.Source, old.SourceName = "", "", "", ""
	old.Secret, old.PrivateKey, old.Passphrase = "", "", ""
	return n != old
}

func (a *App) DeleteNode(name string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lib.node(name).Source != "" {
		return errors.New("订阅节点由订阅统一管理")
	}
	for _, r := range a.lib.Routes {
		if r.uses(name) {
			return errors.New("节点仍被端口引用，请先修改端口")
		}
	}
	l := a.lib
	l.Nodes = slices.DeleteFunc(slices.Clone(l.Nodes), func(n Node) bool { return n.Name == name })
	return a.commit(l)
}

func (a *App) busy(p int) bool { return a.running[p] != nil || a.starting[p] }

func (a *App) SaveRoute(old int, r Route) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	r.Resume = false
	r.Alias = strings.TrimSpace(r.Alias)
	if a.busy(old) || a.busy(r.Port) {
		return errors.New("请先停止相关端口")
	}
	l := a.lib
	l.Routes = slices.Clone(l.Routes)
	if old == 0 {
		l.Routes = append(l.Routes, r)
	} else {
		i := slices.IndexFunc(l.Routes, func(t Route) bool { return t.Port == old })
		if i < 0 {
			return errors.New("端口不存在")
		}
		l.Routes[i] = r
	}
	return a.commit(l)
}

func (a *App) DeleteRoute(p int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.busy(p) {
		return errors.New("请先停止端口")
	}
	l := a.lib
	l.Routes = slices.DeleteFunc(slices.Clone(l.Routes), func(r Route) bool { return r.Port == p })
	return a.commit(l)
}

func (a *App) restorePorts() {
	var ports []int
	for _, r := range a.lib.Routes {
		if r.Resume {
			ports = append(ports, r.Port)
		}
	}
	a.restoreErrors = make(map[int]string)
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		for _, p := range ports {
			_ = a.start(p, true)
		}
	}()
}

func (a *App) rememberPort(p int, resume bool) error {
	l := a.lib
	for i, r := range l.Routes {
		if r.Port == p && r.Resume != resume {
			l.Routes = slices.Clone(l.Routes)
			l.Routes[i].Resume = resume
			return a.commit(l)
		}
	}
	return nil
}

func (a *App) Start(p int) error { return a.start(p, false) }

func (a *App) start(p int, restoring bool) error {
	a.mu.Lock()
	if e := a.ready(); e != nil {
		a.mu.Unlock()
		return e
	}
	i := slices.IndexFunc(a.lib.Routes, func(r Route) bool { return r.Port == p })
	if i < 0 || a.busy(p) {
		a.mu.Unlock()
		return errors.New("端口不存在或正在使用")
	}
	r := a.lib.Routes[i]
	if restoring && !r.Resume {
		a.mu.Unlock()
		return nil
	}
	delete(a.restoreErrors, p)
	items := a.lib.candidates(r)
	entry, exit := a.lib.node(r.Entry), a.lib.node(r.Exit)
	if job := a.checks[p]; job != nil && job.result.Busy {
		a.cancelCheck(p)
	}
	a.starting[p] = true
	a.mu.Unlock()
	l, e := listenRoute(a.ctx, p, entry, exit, !r.NoReconnect, items...)
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.starting, p)
	if e != nil {
		if restoring {
			a.restoreErrors[p] = e.Error()
		}
		return e
	}
	if a.closed {
		l.stop()
		return errors.New("程序正在退出")
	}
	if err := a.rememberPort(p, true); err != nil {
		l.stop()
		return err
	}
	a.running[p] = l
	return nil
}

func (a *App) Stop(p int) error {
	a.mu.Lock()
	if a.starting[p] {
		a.mu.Unlock()
		return errors.New("端口状态切换中")
	}
	if err := a.rememberPort(p, false); err != nil {
		a.mu.Unlock()
		return err
	}
	delete(a.restoreErrors, p)
	l := a.running[p]
	if l == nil {
		a.mu.Unlock()
		return nil
	}
	if job := a.checks[p]; job != nil && (job.result.Busy || identity(l.entry) != identity(a.lib.node(job.route.Entry))) {
		a.cancelCheck(p)
	}
	delete(a.running, p)
	a.starting[p] = true
	a.mu.Unlock()
	l.stop()
	a.mu.Lock()
	delete(a.starting, p)
	a.mu.Unlock()
	return nil
}

func (a *App) shutdown() {
	a.mu.Lock()
	a.closed = true
	if a.subCancel != nil {
		a.subCancel()
	}
	for p := range a.checks {
		a.cancelCheck(p)
	}
	for _, j := range a.nodeChecks {
		j.cancel()
	}
	all := a.running
	a.running = map[int]*listener{}
	a.mu.Unlock()
	for _, l := range all {
		l.stop()
	}
	a.workers.Wait()
	if a.store.db != nil {
		a.store.db.Close()
	}
}
