package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func (a *App) startLocalAPI(dir string) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	token := rand.Text()
	path := filepath.Join(dir, "api.json")
	data, err := json.Marshal(map[string]string{"url": "http://" + ln.Addr().String(), "token": token})
	if err == nil {
		err = os.WriteFile(path, data, 0600)
	}
	if err != nil {
		ln.Close()
		return err
	}
	server := &http.Server{Handler: a.apiHandler(token), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		<-a.subCtx.Done()
		_ = server.Shutdown(context.Background())
		_ = os.Remove(path)
	}()
	go server.Serve(ln)
	return nil
}

func (a *App) apiHandler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ports", func(w http.ResponseWriter, r *http.Request) {
		state, err := a.State()
		if err != nil {
			http.Error(w, err.Error(), 503)
			return
		}
		_ = json.NewEncoder(w).Encode(state.Routes)
	})
	mux.HandleFunc("POST /v1/ports/{port}/{action}", func(w http.ResponseWriter, r *http.Request) {
		p, err := strconv.Atoi(r.PathValue("port"))
		if err != nil || p < 1024 || p > 65535 {
			http.Error(w, "invalid port", 400)
			return
		}
		switch r.PathValue("action") {
		case "start":
			err = a.Start(p)
		case "stop":
			err = a.Stop(p)
		case "probe":
			_, err = a.Probe(p)
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		mux.ServeHTTP(w, r)
	})
}
