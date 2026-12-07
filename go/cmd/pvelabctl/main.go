// Command pvelabctl prepares and operates the Proxmox VE homelab.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/benascode/proxmox-homelab-services/go/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Execute(ctx)
	stop()
	os.Exit(code)
}
