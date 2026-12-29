package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

const restartArg = "--wait-for-restart"

// Wait before acquiring the Wails single-instance lock or opening the database.
func waitForRestart(args []string) error {
	if len(args) != 2 || args[0] != restartArg {
		return nil
	}
	raw, err := strconv.ParseUint(args[1], 10, strconv.IntSize)
	if err != nil {
		return err
	}
	parent := windows.Handle(raw)
	defer windows.CloseHandle(parent)
	_, err = windows.WaitForSingleObject(parent, windows.INFINITE)
	return err
}

func (a *App) Restart() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.restarting || a.closed {
		return nil
	}
	path, err := os.Executable()
	if err != nil {
		return err
	}
	launcher := filepath.Join(filepath.Dir(path), "ProxyCore.exe")
	if _, err = os.Stat(launcher); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		launcher = path
	}
	// The new process inherits a real handle to this instance, so it waits
	// for shutdown even if Windows later reuses the PID.
	parent, err := windows.OpenProcess(windows.SYNCHRONIZE, true, uint32(os.Getpid()))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(parent)
	cmd := exec.Command(launcher, restartArg, strconv.FormatUint(uint64(parent), 10))
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(parent)}}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	a.restarting = true
	go runtime.Quit(a.ctx)
	return nil
}
