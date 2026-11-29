// Command warpsocks exposes Cloudflare WARP (consumer, WARP+ or Zero Trust)
// as a SOCKS5 proxy using kernel WireGuard and hev-socks5-server.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/DejavuMoe/warpsocks/internal/app"
	"github.com/DejavuMoe/warpsocks/internal/config"
)

var version = "dev"

const usage = `warpsocks - Cloudflare WARP as a SOCKS5 proxy

Usage: warpsocks <command>

Commands:
  run            start the service (default)
  healthcheck    end-to-end check: handshake, TCP and UDP through SOCKS5
  status         registration, tunnel and egress (IPv4/IPv6) details
  register       register now if no identity exists (does not touch the network)
  license <key>  bind a WARP+ license (consumer)
  unregister     delete the registration at Cloudflare and locally
  diag           dump links, rules, routes, nftables, wg and hev config
  version        print the version

Configuration is read from environment variables.
See https://github.com/DejavuMoe/warpsocks
`

const (
	exitOK     = 0
	exitError  = 1
	exitConfig = 2
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	cmd := "run"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return exitOK
	case "version", "--version":
		fmt.Println(version)
		return exitOK
	case "diag":
		return report(app.Diag(os.Stdout))
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "configuration error:\n%v\n", err)
		return exitConfig
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "run":
		log.Info("starting warpsocks", "version", version, "mode", cfg.Mode)
		if err := app.Run(ctx, cfg, log); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("fatal", "err", err)
			return exitError
		}
		return exitOK
	case "healthcheck":
		if err := app.Healthcheck(ctx, cfg, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			return exitError
		}
		return exitOK
	case "status":
		return report(app.Status(ctx, cfg, os.Stdout))
	case "register":
		return report(register(ctx, cfg, log))
	case "license":
		if len(args) < 2 {
			return report(errors.New("usage: warpsocks license <key>"))
		}
		return report(setLicense(ctx, cfg, log, args[1]))
	case "unregister":
		return report(unregister(ctx, cfg, log))
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		return exitConfig
	}
}

func register(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	id, err := app.NewManager(cfg, log).Ensure(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("device %s (%s, %s)\n", id.DeviceID, id.Source, id.Account.AccountType)
	return nil
}

func setLicense(ctx context.Context, cfg *config.Config, log *slog.Logger, key string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	m := app.NewManager(cfg, log)
	id, err := m.Store.Load()
	if err != nil {
		return err
	}
	if id == nil {
		return errors.New("no registration yet; start the service first")
	}
	if err := m.SetLicense(ctx, id, key); err != nil {
		return err
	}
	fmt.Printf("license bound: account type %s\n", id.Account.AccountType)
	fmt.Println("set WARP_LICENSE to the same key so it is kept after re-registration")
	return nil
}

func unregister(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	m := app.NewManager(cfg, log)
	id, err := m.Store.Load()
	if err != nil {
		return err
	}
	if id == nil {
		fmt.Println("no registration")
		return nil
	}
	if err := m.Delete(ctx, id); err != nil {
		return err
	}
	fmt.Printf("device %s deleted; restart the container to register a new one\n", id.DeviceID)
	return nil
}

func report(err error) int {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	return exitOK
}
