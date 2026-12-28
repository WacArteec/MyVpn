// Package cmd holds the command line surface: the panel, the node agent and
// the operational helpers that must run without the panel.
package cmd

import (
	"context"
	"log/slog"
	"os"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/modules/setting"

	"github.com/urfave/cli/v3"
)

// App is the root command.
var App = &cli.Command{
	Name:  setting.AppName,
	Usage: "cu3rd vpn control plane and node agent",
	Flags: []cli.Flag{
		&cli.StringFlag{Name: "log-level", Value: "info", Usage: "debug, info, warn or error"},
	},
	Commands: []*cli.Command{
		webCommand,
		healthCommand,
		nodeCommand,
		migrateCommand,
		adminCommand,
	},
}

// Run executes the command line.
func Run(args []string) error {
	App.Version = setting.Version
	return App.Run(context.Background(), args)
}

// setupLogger installs the process logger.
func setupLogger(level string) {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})
	slog.SetDefault(slog.New(handler))
}
