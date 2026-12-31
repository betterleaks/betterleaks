package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/betterleaks/betterleaks/v2/cmd"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd.ExecuteContext(ctx)
}
