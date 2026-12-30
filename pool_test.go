package main

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
)

func TestPoolPrimaryBackupAndRecovery(t *testing.T) {
	var tried []string
	fails := map[string]bool{}
	makeCandidate := func(name string, backup bool, delay int64) candidate {
		return candidate{node: Node{Name: name}, backup: backup, delay: delay, checked: true, listener: &listener{upstream: upstream{dial: func(context.Context, string) (net.Conn, error) {
			tried = append(tried, name)
			if fails[name] {
				return nil, errors.New("offline")
			}
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}}}}
	}
	p := routePool{items: []candidate{makeCandidate("slow", false, 80), makeCandidate("backup", true, 1), makeCandidate("fast", false, 20)}}
	verify := func(want ...string) {
		t.Helper()
		tried = nil
		c, e := p.dial(t.Context(), "target")
		if e != nil {
			t.Fatal(e)
		}
		c.Close()
		if !slices.Equal(tried, want) || p.last != want[len(want)-1] {
			t.Fatalf("used %v, want %v", tried, want)
		}
	}
	verify("fast")
	fails["fast"] = true
	verify("fast", "slow")
	fails["slow"] = true
	verify("fast", "slow", "backup")
	delete(fails, "fast")
	verify("fast")
}
