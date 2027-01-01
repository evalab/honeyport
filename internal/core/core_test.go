package core_test

import (
	"context"
	"errors"
	"testing"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"
)

func TestUnknownModule(t *testing.T) {
	t.Parallel()

	var cfg config.Config

	cfg.ListenIP = "127.0.0.1"
	cfg.Listeners = []config.Listener{{Module: "missing", Port: 2222}}

	server := core.New(cfg, nil, nil)

	err := server.Run(context.Background())
	if !errors.Is(err, core.ErrUnknownModule) {
		t.Fatalf("got %v, want unknown module", err)
	}
}
