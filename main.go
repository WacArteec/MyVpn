// Command vpn is the cu3rd VPN control plane and the node agent in one binary.
package main

import (
	"log/slog"
	"os"

	"git.cu3rd.ru/cu3rd/vpn/cmd"
)

func main() {
	if err := cmd.Run(os.Args); err != nil {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}
