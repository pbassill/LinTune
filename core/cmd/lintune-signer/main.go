// SPDX-License-Identifier: AGPL-3.0-or-later

// Command lintune-signer runs the LinTune signing service on a Unix socket.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/pbassill/lintune/core/signer"
)

func main() {
	cfgPath := flag.String("config", "/etc/lintune/signer.json", "configuration file")
	flag.Parse()

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read config: %v", err)
	}
	var cfg signer.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	svc, err := signer.Load(cfg)
	if err != nil {
		log.Fatalf("load: %v", err)
	}

	_ = os.Remove(cfg.Socket)
	old := syscall.Umask(0o117)
	ln, err := net.Listen("unix", cfg.Socket)
	syscall.Umask(old)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	if cfg.SocketGroup != "" {
		g, err := user.LookupGroup(cfg.SocketGroup)
		if err != nil {
			log.Fatalf("socket group: %v", err)
		}
		gid, _ := strconv.Atoi(g.Gid)
		if err := os.Chown(cfg.Socket, -1, gid); err != nil {
			log.Fatalf("chown socket: %v", err)
		}
	}
	if err := os.Chmod(cfg.Socket, 0o660); err != nil {
		log.Fatalf("chmod socket: %v", err)
	}

	srv := &http.Server{Handler: svc.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second}
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		<-ch
		_ = srv.Close()
	}()
	fmt.Fprintf(os.Stderr, "lintune-signer listening on %s\n", cfg.Socket)
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
