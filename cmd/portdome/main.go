package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/evalab/portdome/internal/config"
	"github.com/evalab/portdome/internal/core"
	"github.com/evalab/portdome/internal/event"
	"github.com/evalab/portdome/internal/module/standard"
)

func main() {
	err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	path := flag.String("config", "config.json", "configuration file")

	flag.Parse()

	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}

	writer, err := event.New(cfg.Events.File)
	if err != nil {
		return err
	}
	defer writer.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	server := core.New(cfg, writer, standard.Registry())

	return server.Run(ctx)
}
