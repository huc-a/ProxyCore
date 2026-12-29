package main

import (
	"context"
	"embed"
	"os"
	"path/filepath"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	if err := waitForRestart(os.Args[1:]); err != nil {
		println(err.Error())
		return
	}
	a := &App{running: map[int]*listener{}, starting: map[int]bool{}}
	err := wails.Run(&options.App{
		Title: "ProxyCore", Width: 1160, Height: 770, MinWidth: 960, MinHeight: 640,
		BackgroundColour: options.NewRGB(246, 248, 251),
		AssetServer:      &assetserver.Options{Assets: assets},
		SingleInstanceLock: &options.SingleInstanceLock{UniqueId: "cd6aa292-acde-4723-b2e1-409550c98fe1",
			OnSecondInstanceLaunch: func(_ options.SecondInstanceData) {
				if a.ctx != nil {
					runtime.WindowUnminimise(a.ctx)
					runtime.WindowShow(a.ctx)
				}
			}},
		OnStartup: func(ctx context.Context) {
			a.ctx = ctx
			dir := filepath.Join(os.Getenv("LOCALAPPDATA"), "ProxyCore")
			if os.Getenv("LOCALAPPDATA") == "" || os.MkdirAll(dir, 0700) != nil {
				a.initError = true
				return
			}
			l, e := a.store.open(filepath.Join(dir, "library.db"))
			a.initError = e != nil
			if e == nil {
				a.lib = l
				a.restorePorts()
				a.startSubscriptions()
				a.startHealthChecks(a.subCtx, 5*time.Minute)
				if err := a.startLocalAPI(dir); err != nil {
					runtime.LogError(ctx, "本地 API 启动失败："+err.Error())
				}
			}
		},
		OnShutdown: func(ctx context.Context) { a.shutdown() },
		Bind:       []any{a},
	})
	if err != nil {
		println(err.Error())
	}
}
