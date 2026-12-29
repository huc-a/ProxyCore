package main

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestRestartWaitsForSignal(t *testing.T) {
	const childHandle = "PROXYCORE_TEST_RESTART_HANDLE"
	if raw := os.Getenv(childHandle); raw != "" {
		if err := waitForRestart([]string{restartArg, raw}); err != nil {
			t.Fatal(err)
		}
		return
	}
	event, err := windows.CreateEvent(&windows.SecurityAttributes{InheritHandle: 1}, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(event)
	cmd := exec.Command(os.Args[0], "-test.run=^TestRestartWaitsForSignal$")
	cmd.Env = append(os.Environ(), childHandle+"="+strconv.FormatUint(uint64(event), 10))
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(event)}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		t.Fatalf("child exited before signal: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := windows.SetEvent(event); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("child did not resume")
	}
}
