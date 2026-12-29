package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// A fresh upstream connection may be retried before any client payload is
// forwarded. Never replay requests, switch exits or retry a credential error.
func retryConnect(dial dialFunc) dialFunc {
	return func(ctx context.Context, dst string) (net.Conn, error) {
		conn, err := dial(ctx, dst)
		var op *net.OpError
		if err == nil || !errors.As(err, &op) || op.Op != "dial" || op.Timeout() || ctx.Err() != nil {
			return conn, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(350 * time.Millisecond):
		}
		return dial(ctx, dst)
	}
}

// One supervisor owns the SSH transport for the entire local port. An
// individual direct-tcpip refusal must not reset other users of that session.
type sshSession struct {
	mu        sync.Mutex
	client    *ssh.Client
	cancel    context.CancelFunc
	done      chan struct{}
	ready     chan struct{}
	status    string
	recovered int
}

func newSSHSession(parent context.Context, n Node, c *ssh.Client, auto bool) *sshSession {
	ctx, cancel := context.WithCancel(parent)
	s := &sshSession{client: c, cancel: cancel, done: make(chan struct{})}
	go s.supervise(ctx, n, c, auto)
	return s
}

func (s *sshSession) close() error {
	s.cancel()
	<-s.done
	return nil
}
func (s *sshSession) state() (string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, s.recovered
}

func (s *sshSession) dial(ctx context.Context, dst string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		s.mu.Lock()
		c, ready := s.client, s.ready
		s.mu.Unlock()
		if c != nil {
			return c.DialContext(ctx, "tcp", dst)
		}
		select {
		case <-ready:
		case <-s.done:
			return nil, errors.New("SSH 已断开")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func watchSSH(ctx context.Context, c *ssh.Client) {
	defer c.Close()
	ended := make(chan struct{})
	go func() { _ = c.Wait(); close(ended) }()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ended:
			return
		case <-tick.C:
			// A negative SSH reply is still a valid heartbeat.
			reply := make(chan error, 1)
			go func() { _, _, e := c.SendRequest("keepalive@openssh.com", true, nil); reply <- e }()
			select {
			case <-ctx.Done():
				return
			case <-ended:
				return
			case <-time.After(10 * time.Second):
				return
			case e := <-reply:
				if e != nil {
					return
				}
			}
		}
	}
}

func (s *sshSession) supervise(ctx context.Context, n Node, c *ssh.Client, auto bool) {
	defer close(s.done)
	failures := 0
	for {
		connected := time.Now()
		watchSSH(ctx, c)
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		s.client = nil
		s.status = "SSH 已断开"
		if !auto {
			s.mu.Unlock()
			return
		}
		s.ready = make(chan struct{})
		s.status = "SSH 重连中"
		s.mu.Unlock()
		if time.Since(connected) >= time.Minute {
			failures = 0
		}
		for {
			delay := time.Second << min(failures, 5)
			failures++
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			next, _, err := sshConnect(ctx, n, false)
			if err != nil {
				if errors.Is(err, errSSHIdentity) || errors.Is(err, errSSHAuth) {
					s.mu.Lock()
					s.status = err.Error()
					s.mu.Unlock()
					return
				}
				continue
			}
			c = next
			s.mu.Lock()
			s.client = c
			s.status = ""
			s.recovered++
			close(s.ready)
			s.mu.Unlock()
			break
		}
	}
}
