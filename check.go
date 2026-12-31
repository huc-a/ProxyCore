package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Only in-memory results are sent to the desktop. Do not retain IP history.
type CheckResult struct {
	Busy                             bool
	IP, Country, Source, At, Message string
	Millis                           int64
}
type checkJob struct {
	candidates []candidate
	nodeName   string
	route      Route
	cancel     context.CancelFunc
	result     CheckResult
}

func (a *App) cancelCheck(p int) {
	if j := a.checks[p]; j != nil {
		j.cancel()
		delete(a.checks, p)
	}
}
func (a *App) CancelChecks() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for p, j := range a.checks {
		if j.result.Busy {
			a.cancelCheck(p)
		}
	}
}

// ProbeNode probes the node alone through its own upstream dialer.
func (a *App) ProbeNode(name string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ready(); err != nil {
		return err
	}
	n := a.lib.node(name)
	if n.Name == "" {
		return errors.New("节点不存在")
	}
	if j := a.nodeChecks[name]; j != nil && j.result.Busy {
		return nil
	}
	if a.nodeChecks == nil {
		a.nodeChecks = make(map[string]*checkJob)
	}
	a.initCheckSlots()
	ctx, cancel := context.WithCancel(a.ctx)
	j := &checkJob{nodeName: name, cancel: cancel, result: CheckResult{Busy: true, Message: "排队中"}}
	a.nodeChecks[name] = j
	a.workers.Add(1)
	go a.runCheck(ctx, j, nil, n, Node{})
	return nil
}

func (a *App) initCheckSlots() {
	if a.checkSlots == nil {
		a.checkSlots = make(chan struct{}, 3)
	}
}

// A zero port means all routes. A stopped route is probed through its own
// upstream, never a connection to another process on the saved port.
func (a *App) Probe(port int) (int, error) {
	return a.probe(port, false)
}

func (a *App) startHealthChecks(ctx context.Context, interval time.Duration) {
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = a.probe(0, true)
			}
		}
	}()
}

func (a *App) probe(port int, runningOnly bool) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ready(); err != nil {
		return 0, err
	}
	if a.checks == nil {
		a.checks = map[int]*checkJob{}
	}
	a.initCheckSlots()
	count := 0
	for _, r := range a.lib.Routes {
		if (port != 0 && port != r.Port) || a.starting[r.Port] || (runningOnly && a.running[r.Port] == nil) {
			continue
		}
		if j := a.checks[r.Port]; j != nil && j.result.Busy {
			continue
		}
		ctx, cancel := context.WithCancel(a.ctx)
		j := &checkJob{candidates: a.lib.candidates(r), route: r, cancel: cancel, result: CheckResult{Busy: true, Message: "排队中"}}
		a.checks[r.Port] = j
		a.workers.Add(1)
		go a.runCheck(ctx, j, a.running[r.Port], a.lib.node(r.Entry), a.lib.node(r.Exit))
		count++
	}
	if count == 0 {
		return 0, errors.New("没有可检测的端口，或正在检测中")
	}
	return count, nil
}

// Publish only if the route hasn't been replaced, stopped or cancelled.
func (a *App) publish(j *checkJob, result CheckResult) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	current := a.checks[j.route.Port]
	if j.nodeName != "" {
		current = a.nodeChecks[j.nodeName]
	}
	if current != j {
		return false
	}
	j.result = result
	return true
}

func (a *App) runCheck(ctx context.Context, j *checkJob, l *listener, entry, exit Node) {
	defer a.workers.Done()
	defer j.cancel()
	retries := []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second}
	for attempt := 0; ; attempt++ {
		select {
		case a.checkSlots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		msg := "检测中"
		if attempt > 0 {
			msg = fmt.Sprintf("重试 %d/3", attempt)
		}
		if !a.publish(j, CheckResult{Busy: true, Message: msg}) {
			<-a.checkSlots
			return
		}
		result := probeRoute(ctx, l, entry, exit, j.candidates...)
		<-a.checkSlots
		if ctx.Err() != nil {
			return
		}
		result.At = time.Now().Format("15:04:05")
		if result.IP != "" || l == nil || j.route.NoReconnect || attempt == len(retries) {
			a.publish(j, result)
			return
		}
		if l.session != nil {
			status, _ := l.session.state()
			if status != "" && status != "SSH 重连中" {
				a.publish(j, result)
				return
			}
		}
		delay := retries[attempt]
		result.Busy = true
		result.Message = fmt.Sprintf("%s · %ds 后重试", result.Message, int(delay.Seconds()))
		if !a.publish(j, result) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// A stopped route is probed through a bare upstream dialer, never through a
// temporary listener: an ephemeral loopback port would still be an
// unauthenticated proxy other local programs could use while it exists.
func probeRoute(ctx context.Context, l *listener, entry, exit Node, items ...candidate) CheckResult {
	if l != nil {
		return probeDial(ctx, l.dial)
	}
	var u upstream
	var err error
	if len(items) > 0 {
		u, _ = poolUpstream(ctx, items, exit, false)
	} else {
		u, err = buildUpstream(ctx, entry, exit, false)
		if err != nil {
			return CheckResult{Message: err.Error()}
		}
	}
	defer u.close()
	return probeDial(ctx, u.dial)
}

func probeDial(ctx context.Context, dial dialFunc) CheckResult {
	return probeTargets(ctx, dial, []string{"https://ipinfo.io/json", "https://api.ipify.org?format=json"})
}

func probeTargets(ctx context.Context, dial dialFunc, targets []string) CheckResult {
	// Dial only through the route upstream, passing the hostname along for
	// remote resolution. No environment proxy and no direct fallback. A new
	// connection per attempt includes TCP, proxy and target TLS handshakes.
	var result CheckResult
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		tr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return dial(ctx, addr) }, DisableKeepAlives: true, MaxResponseHeaderBytes: 32768}
		client := http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
		if err != nil {
			continue
		}
		start := time.Now()
		res, err := client.Do(req)
		if err != nil {
			result.Message = "连接失败"
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				result.Message = "检测超时"
			}
			continue
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 8193))
		elapsed := time.Since(start)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			result.Message = fmt.Sprintf("检测服务 HTTP %d", res.StatusCode)
			continue
		}
		var body struct{ IP, Country string }
		if err != nil || len(data) > 8192 || json.Unmarshal(data, &body) != nil {
			result.Message = "检测响应无效"
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(body.IP))
		if err != nil || !ip.IsGlobalUnicast() || ip.Unmap().IsPrivate() || ip.Zone() != "" {
			result.Message = "出口 IP 无效"
			continue
		}
		country := strings.ToUpper(body.Country)
		if len(country) != 2 || strings.Trim(country, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
			country = ""
		}
		return CheckResult{IP: ip.Unmap().String(), Country: country, Source: req.URL.Hostname(), Millis: max(1, elapsed.Milliseconds())}
	}
	return result
}
