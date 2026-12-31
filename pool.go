package main

import (
	"cmp"
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// Node names cannot contain control characters, so newline-separated lists
// preserve the comparable Route value used by check invalidation.
func members(list string) []string {
	if list == "" {
		return nil
	}
	return strings.Split(list, "\n")
}
func (r Route) uses(name string) bool {
	return name == r.Entry || name == r.Exit || slices.Contains(members(r.Peers), name) || slices.Contains(members(r.Backups), name)
}

type candidate struct {
	node     Node
	backup   bool
	upstream *upstream
	delay    int64
	checked  bool
}

func (l Library) candidates(r Route) []candidate {
	if r.Peers == "" && r.Backups == "" {
		return nil
	}
	out := []candidate{{node: l.node(r.Entry)}}
	for _, name := range members(r.Peers) {
		out = append(out, candidate{node: l.node(name)})
	}
	for _, name := range members(r.Backups) {
		out = append(out, candidate{node: l.node(name), backup: true})
	}
	return out
}

type routePool struct {
	mu      sync.Mutex
	items   []candidate
	changed chan struct{}
	wg      sync.WaitGroup
	last    string
}

func (p *routePool) notify() { close(p.changed); p.changed = make(chan struct{}) }
func (p *routePool) status() (string, []Node) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var nodes []Node
	for _, c := range p.items {
		nodes = append(nodes, c.node)
	}
	return p.last, nodes
}
// Candidates keep only a dialer. Opening a listener per candidate would
// expose extra unauthenticated loopback proxy ports to other local programs.
func (p *routePool) monitor(ctx context.Context, i int, exit Node, auto bool) {
	defer p.wg.Done()
	var u *upstream
	for ctx.Err() == nil {
		if u == nil {
			if built, err := buildUpstream(ctx, p.items[i].node, exit, auto); err == nil {
				u = &built
			}
		}
		var ms int64
		if u != nil {
			ms = probeDial(ctx, u.dial).Millis
		}
		p.mu.Lock()
		p.items[i].upstream = u
		p.items[i].delay = ms
		p.items[i].checked = true
		p.notify()
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// Xray may retain the dialing context after returning a stream. Stop the
// handshake timer on success and release that context when the stream closes.
type poolConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *poolConn) Close() error { c.cancel(); return c.Conn.Close() }

func (p *routePool) dial(ctx context.Context, addr string) (net.Conn, error) {
	for {
		p.mu.Lock()
		var ready []candidate
		pending := false
		for _, c := range p.items {
			if c.delay > 0 {
				ready = append(ready, c)
			}
			pending = pending || !c.checked
		}
		changed := p.changed
		p.mu.Unlock()
		if len(ready) == 0 && pending {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-changed:
				continue
			}
		}
		slices.SortStableFunc(ready, func(a, b candidate) int {
			if a.backup != b.backup {
				if a.backup {
					return 1
				}
				return -1
			}
			return cmp.Compare(a.delay, b.delay)
		})
		for _, c := range ready {
			attempt, cancel := context.WithCancel(ctx)
			timer := time.AfterFunc(8*time.Second, cancel)
			conn, err := c.upstream.dial(attempt, addr)
			timely := timer.Stop()
			if !timely && err == nil {
				conn.Close()
				err = context.DeadlineExceeded
			}
			if err == nil {
				p.mu.Lock()
				p.last = c.node.Name
				p.mu.Unlock()
				return &poolConn{conn, cancel}, nil
			}
			cancel()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, errors.New("所选主用和备用节点均未能连接")
	}
}
func poolUpstream(ctx context.Context, items []candidate, exit Node, auto bool) (upstream, *routePool) {
	monitorCtx, cancel := context.WithCancel(ctx)
	p := &routePool{items: items, changed: make(chan struct{})}
	for i := range items {
		p.wg.Add(1)
		go p.monitor(monitorCtx, i, exit, auto)
	}
	return upstream{dial: p.dial, close: func() error {
		cancel()
		p.wg.Wait()
		for _, c := range p.items {
			if c.upstream != nil {
				c.upstream.close()
			}
		}
		return nil
	}}, p
}
