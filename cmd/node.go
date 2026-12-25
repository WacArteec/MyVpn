package cmd

import (
	"context"
	"os/signal"
	"syscall"

	"git.cu3rd.ru/cu3rd/vpn/services/agent"

	"github.com/urfave/cli/v3"
)

var nodeCommand = &cli.Command{
	Name:  "node",
	Usage: "run the data-plane agent: supervise engines and report usage",
	Flags: []cli.Flag{
		&cli.StringFlag{Name: "panel", Usage: "panel base URL", Sources: cli.EnvVars("VPN_PANEL_URL")},
		&cli.StringFlag{Name: "token", Usage: "node token issued by the panel", Sources: cli.EnvVars("VPN_NODE_TOKEN")},
		&cli.StringFlag{Name: "state-dir", Value: "/var/lib/vpn-node", Usage: "where engine configs and keys live", Sources: cli.EnvVars("VPN_NODE_STATE_DIR")},
		&cli.StringFlag{Name: "engines-dir", Value: "/usr/local/bin", Usage: "where the engine binaries live", Sources: cli.EnvVars("VPN_NODE_ENGINES_DIR")},
	},
	Action: func(ctx context.Context, cmd *cli.Command) error {
		setupLogger(cmd.String("log-level"))
		// SIGTERM от k8s и Ctrl-C дают агенту время погасить движки штатно,
		// чтобы туннель не оборвался вместе с процессом.
		ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		return agent.Run(ctx, agent.Options{
			PanelURL:   cmd.String("panel"),
			Token:      cmd.String("token"),
			StateDir:   cmd.String("state-dir"),
			EnginesDir: cmd.String("engines-dir"),
		})
	},
}
