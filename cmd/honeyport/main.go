package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"
	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module/registry"
)

func main() {
	err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() (err error) {
	path := flag.String("config", "config.json", "configuration file")

	flag.Parse()

	cfg, localErr := config.Load(*path)
	if localErr != nil {
		return localErr
	}

	var writer *event.Writer

	writer, localErr = event.New(cfg.Events.File, cfg.Events.QueueSize)
	if localErr != nil {
		return localErr
	}
	defer writer.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stopReopen := watchReopen(ctx, writer)
	defer stopReopen()

	server := core.New(cfg, writer, registry.All())

	return server.Run(ctx)
}

func watchReopen(ctx context.Context, writer *event.Writer) (stopWatching func()) {
	reopen := make(chan os.Signal, 1)
	signal.Notify(reopen, syscall.SIGHUP)

	go func() {
		for {
			select {
			case <-reopen:
				err := writer.Reopen()
				if err != nil {
					fmt.Fprintln(os.Stderr, "event reopen failed:", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	return func() { signal.Stop(reopen) }
}
