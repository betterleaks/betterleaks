package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/betterleaks/betterleaks/v2/cmd"
	"github.com/betterleaks/betterleaks/v2/version"
)

func main() {
	version.SetGoInstallVersion()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cmd.ExecuteContext(ctx)
}
