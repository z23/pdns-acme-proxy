// Command pdns-acme-proxy is the binary entry point.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/z23/pdns-acme-proxy/internal/config"
	"github.com/z23/pdns-acme-proxy/internal/logging"
	"github.com/z23/pdns-acme-proxy/internal/proxy"
)

const defaultConfigPath = "/etc/pdns-acme-proxy/config.yaml"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "pdns-acme-proxy: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", defaultConfigPath, "path to config file")
	flag.Parse()

	cfg, warn, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	logger := logging.NewLogger(cfg.LogLevel)
	slog.SetDefault(logger)

	if warn != nil {
		logger.Warn("config warning", slog.String("warn", warn.Error()))
	}
	if !cfg.IsLoopback() {
		logger.Warn("listen address is not loopback; deployment expects 127.0.0.1 behind a fronting reverse proxy",
			slog.String("listen", cfg.Listen))
	}

	server, err := proxy.New(cfg, logger)
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1 MiB; matches PATCH body cap
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)

	srvErr := make(chan error, 1)
	go func() {
		logger.Info("starting", slog.String("listen", cfg.Listen),
			slog.String("upstream", cfg.Upstream.URL))
		err := httpSrv.ListenAndServe()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
			return
		}
		srvErr <- nil
	}()

	for {
		select {
		case err := <-srvErr:
			return err
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGHUP:
				handleReload(logger, server, *configPath)
			case syscall.SIGTERM, syscall.SIGINT:
				logger.Info("shutdown requested", slog.String("signal", sig.String()))
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := httpSrv.Shutdown(ctx); err != nil {
					return fmt.Errorf("shutdown: %w", err)
				}
				return nil
			}
		}
	}
}

func handleReload(logger *slog.Logger, server *proxy.Server, path string) {
	next, warn, err := config.Load(path)
	if err != nil {
		logger.Error("config reload failed; keeping previous config",
			slog.String("err", err.Error()))
		return
	}
	if warn != nil {
		logger.Warn("config reload warning", slog.String("warn", warn.Error()))
	}
	if err := server.ReloadConfig(next); err != nil {
		logger.Error("config reload refused; keeping previous config",
			slog.String("err", err.Error()))
		return
	}
	logger.Info("config reloaded")
}
