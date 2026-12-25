package cmd

import (
	"context"
	"fmt"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/invite"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"

	"github.com/urfave/cli/v3"
)

var adminCommand = &cli.Command{
	Name:  "admin",
	Usage: "operate the panel from the shell: invites, roles, accounts",
	Commands: []*cli.Command{
		{
			Name:  "invite",
			Usage: "mint an invitation link",
			Flags: []cli.Flag{
				&cli.StringFlag{Name: "role", Value: "user", Usage: "role the invitee gets: user or admin"},
				&cli.StringFlag{Name: "email", Usage: "restrict the invitation to one email"},
				&cli.IntFlag{Name: "hours", Value: 72, Usage: "how long the link stays valid"},
			},
			Action: func(ctx context.Context, cmd *cli.Command) error {
				return withDB(ctx, cmd, func(ctx context.Context) error {
					role := user.Role(cmd.String("role"))
					token, err := crypto.NewToken(24)
					if err != nil {
						return err
					}
					inv, err := invite.Create(ctx, crypto.HashToken(token), cmd.String("email"), role, 0,
						time.Duration(cmd.Int("hours"))*time.Hour)
					if err != nil {
						return err
					}
					fmt.Printf("invite #%d (%s) valid until %s\n%s/invite/%s\n",
						inv.ID, inv.Role, time.Unix(inv.ExpiresUnix, 0).Format(time.RFC3339), setting.AppURL, token)
					return nil
				})
			},
		},
		{
			Name:  "promote",
			Usage: "change the role of an account",
			Flags: []cli.Flag{
				&cli.StringFlag{Name: "role", Value: "admin", Usage: "user, admin or superadmin"},
			},
			Action: func(ctx context.Context, cmd *cli.Command) error {
				return withDB(ctx, cmd, func(ctx context.Context) error {
					login := cmd.Args().First()
					if login == "" {
						return fmt.Errorf("usage: vpn admin promote <login> --role admin")
					}
					u, err := user.GetByLogin(ctx, login)
					if err != nil {
						return err
					}
					if u.IsSuperadmin() && cmd.String("role") != string(user.RoleSuperadmin) {
						return fmt.Errorf("%s is the owner account and keeps its role", login)
					}
					if err := user.SetRole(ctx, u.ID, user.Role(cmd.String("role"))); err != nil {
						return err
					}
					fmt.Printf("%s is now %s\n", login, cmd.String("role"))
					return nil
				})
			},
		},
		nodeCommandAdmin,
		endpointCommandAdmin,
		subscriptionCommandAdmin,
		{
			Name:  "users",
			Usage: "list accounts",
			Action: func(ctx context.Context, cmd *cli.Command) error {
				return withDB(ctx, cmd, func(ctx context.Context) error {
					users, total, err := user.List(ctx, 0, 200)
					if err != nil {
						return err
					}
					fmt.Printf("%d accounts\n", total)
					for _, u := range users {
						fmt.Printf("  %-24s %-11s %-8s %s\n", u.Login, u.Role, u.Status, u.Email)
					}
					return nil
				})
			},
		},
	},
}

// withDB loads the configuration and opens the database for a subcommand.
func withDB(ctx context.Context, cmd *cli.Command, fn func(context.Context) error) error {
	setupLogger(cmd.String("log-level"))
	if err := setting.Load(); err != nil {
		return err
	}
	if err := db.InitEngine(ctx); err != nil {
		return err
	}
	// Владелец должен существовать до первого входа: приглашения и роли
	// ссылаются на аккаунт, а панель ещё может быть не запущена.
	if _, err := user.EnsureSuperadmin(ctx, setting.SuperAdminLogin); err != nil {
		return err
	}
	return fn(ctx)
}
