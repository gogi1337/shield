// Command shield is the shield daemon and its command-line client.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"shield/internal/api"
	"shield/internal/cli"
	"shield/internal/config"
	"shield/internal/daemon"
	"shield/internal/loader"
)

const usage = `shield - eBPF/XDP DDoS filter for one server

Daemon:
  shield daemon [-c config]          run the filter (normally via systemd)
  shield config validate [-c config] check a config file without applying it

Client (talks to the daemon; read-only commands work for group "shield"):
  shield status                      interface, modes, state, warnings
  shield stats                       counters per reason (pass/drop)
  shield traffic                     in/out per protocol and per service port
  shield top [n]                     top sources by packets/s
  shield history [5m|1h|24h|7d]      traffic history (default 1h)
  shield mitigation                  adaptive state and baselines
  shield mitigation set <state>      force NORMAL|ELEVATED|MITIGATING|HIGH_RISK|RECOVERY
  shield mitigation auto             let the adaptive engine decide again
  shield blocks                      active blocks
  shield block <ip|cidr> [seconds]   block (0/omitted = until unblock)
  shield unblock <ip|cidr>
  shield allowlist                   allowlist and trusted proxies
  shield allow <ip|cidr>             add to the allowlist until restart
  shield unallow <ip|cidr>           remove a runtime allowlist entry
  shield reload                      re-read the config (old one kept on error)
  shield off                         emergency: detach the filter now and stop
  shield version

Flags: -s socket (default ` + api.DefaultSocket + `), -json (client output as JSON)
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Print(usage)
		return 0
	}
	switch args[0] {
	case "version":
		fmt.Println(daemon.Version)
		return 0
	case "daemon":
		return runDaemon(args[1:])
	case "config":
		if len(args) < 2 || args[1] != "validate" {
			fmt.Fprintln(os.Stderr, "usage: shield config validate [-c config]")
			return 2
		}
		return validate(args[2:])
	}

	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	sock := fs.String("s", api.DefaultSocket, "daemon socket")
	asJSON := fs.Bool("json", false, "print JSON")
	cmd := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	err := cli.Run(os.Stdout, *sock, cmd, fs.Args(), *asJSON)
	if err != nil && cmd == "off" && errors.Is(err, api.ErrNoDaemon) {
		// Daemon gone: with fail_mode keep the program may still be pinned.
		if uerr := loader.Unpin(loader.DefaultPinDir); uerr != nil {
			fmt.Fprintln(os.Stderr, "shield off: daemon not running; removing pinned filter failed:", uerr)
			return 1
		}
		fmt.Println("daemon not running; removed any pinned shield filter")
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "shield:", err)
		return 1
	}
	return 0
}

func validate(args []string) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	path := fs.String("c", config.DefaultPath, "config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if w := cli.SSHClientWarning(c.Management.Allow, c.Mode); w != "" {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	fmt.Printf("%s: ok (interface %s, mode %s, %d services)\n", *path, c.Interface, c.Mode, len(c.Services))
	return 0
}

func runDaemon(args []string) int {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	path := fs.String("c", config.DefaultPath, "config file")
	sock := fs.String("s", api.DefaultSocket, "socket path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var lvl slog.Level
	lvl.UnmarshalText([]byte(c.Logging.Level))
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
	slog.SetDefault(log)

	d := daemon.New(c, daemon.Options{ConfigPath: *path, SocketPath: *sock, Log: log})
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := d.ReloadFile(); err != nil {
				log.Error("reload (SIGHUP)", "err", err)
			}
		}
	}()
	if err := d.Run(ctx); err != nil {
		log.Error("shield failed", "err", err)
		return 1
	}
	return 0
}
