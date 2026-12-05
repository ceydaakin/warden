package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/ceydaakin/warden/internal/cli"
)

// version is set at release time by GoReleaser (-X main.version=...).
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cli.Version = version
	app, err := cli.New()
	if err != nil {
		fmt.Fprintln(os.Stderr, "warden:", err)
		os.Exit(1)
	}
	os.Exit(app.Run(ctx, os.Args[1:]))
}
