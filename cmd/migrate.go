package cmd

import (
	"context"
	"fmt"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/migrations"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"

	"github.com/urfave/cli/v3"
)

var migrateCommand = &cli.Command{
	Name:  "migrate",
	Usage: "apply pending schema migrations and exit",
	Action: func(ctx context.Context, cmd *cli.Command) error {
		setupLogger(cmd.String("log-level"))
		if err := setting.Load(); err != nil {
			return err
		}
		if err := db.InitEngine(ctx); err != nil {
			return err
		}
		fmt.Printf("schema version: %d\n", migrations.ExpectedVersion())
		return nil
	},
}
