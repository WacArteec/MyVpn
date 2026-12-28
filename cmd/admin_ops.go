package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/node"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol/hysteria"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol/olcrtc"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"
	subsvc "git.cu3rd.ru/cu3rd/vpn/services/subscription"

	"github.com/urfave/cli/v3"
)

// The admin subcommands below exist so a fresh deployment can be brought up
// without a browser: create the node, register the conference, mint the first
// device. They are also the recovery path when the panel is unreachable.

var nodeCommandAdmin = &cli.Command{
	Name:  "node",
	Usage: "register a data-plane node and print its token once",
	Flags: []cli.Flag{
		&cli.StringFlag{Name: "name", Required: true, Usage: "node name, e.g. grm"},
	},
	Action: func(ctx context.Context, cmd *cli.Command) error {
		return withDB(ctx, cmd, func(ctx context.Context) error {
			name := cmd.String("name")
			token, err := crypto.NewToken(32)
			if err != nil {
				return err
			}
			n, err := node.Create(ctx, name, crypto.HashToken(token))
			if err != nil {
				return fmt.Errorf("create node %q (already registered?): %w", name, err)
			}
			fmt.Printf("node #%d %s\nVPN_NODE_TOKEN=%s\n", n.ID, n.Name, token)
			fmt.Println("токен показывается один раз: положите его в секрет VPN_NODE_TOKEN")
			return nil
		})
	},
}

var endpointCommandAdmin = &cli.Command{
	Name:  "endpoint",
	Usage: "register a protocol configuration on a node",
	Flags: []cli.Flag{
		&cli.StringFlag{Name: "node", Required: true, Usage: "node name"},
		&cli.StringFlag{Name: "name", Required: true, Usage: "endpoint name shown to users"},
		&cli.StringFlag{Name: "protocol", Value: olcrtc.Kind, Usage: "olcrtc, hysteria or vless"},
		&cli.StringFlag{Name: "config", Usage: "protocol config as JSON; empty prints an example"},
		&cli.BoolFlag{Name: "enable", Usage: "enable right away"},
	},
	Action: func(ctx context.Context, cmd *cli.Command) error {
		return withDB(ctx, cmd, func(ctx context.Context) error {
			kind := cmd.String("protocol")
			driver, err := protocol.Get(kind)
			if err != nil {
				return err
			}
			raw := cmd.String("config")
			if raw == "" {
				fmt.Println(exampleConfig(kind))
				return nil
			}
			if err := driver.ValidateConfig(json.RawMessage(raw)); err != nil {
				return fmt.Errorf("config rejected: %w", err)
			}
			nodes, err := node.List(ctx)
			if err != nil {
				return err
			}
			var nodeID int64
			for _, n := range nodes {
				if n.Name == cmd.String("node") {
					nodeID = n.ID
				}
			}
			if nodeID == 0 {
				return fmt.Errorf("node %q is not registered", cmd.String("node"))
			}
			ep, err := endpoint.Create(ctx, nodeID, cmd.String("name"), kind, raw)
			if err != nil {
				return err
			}
			if cmd.Bool("enable") {
				if err := endpoint.SetEnabled(ctx, ep.ID, true); err != nil {
					return err
				}
			}
			fmt.Printf("endpoint #%d %s (%s) on node %s, enabled=%v\n", ep.ID, ep.Name, ep.Protocol, cmd.String("node"), cmd.Bool("enable"))
			return nil
		})
	},
}

var subscriptionCommandAdmin = &cli.Command{
	Name:  "sub",
	Usage: "mint a device credential and print what the client imports",
	Flags: []cli.Flag{
		&cli.StringFlag{Name: "user", Required: true, Usage: "account login"},
		&cli.IntFlag{Name: "endpoint", Required: true, Usage: "endpoint id"},
		&cli.StringFlag{Name: "label", Value: "cli", Usage: "device label"},
		&cli.StringFlag{Name: "out", Usage: "write the client config here instead of stdout"},
	},
	Action: func(ctx context.Context, cmd *cli.Command) error {
		return withDB(ctx, cmd, func(ctx context.Context) error {
			keyring, err := crypto.NewKeyring(setting.EncKeys...)
			if err != nil {
				return err
			}
			u, err := user.GetByLogin(ctx, cmd.String("user"))
			if err != nil {
				return err
			}
			subs := subsvc.New(keyring)
			sub, err := subs.Create(ctx, u, u.ID, int64(cmd.Int("endpoint")), cmd.String("label"))
			if err != nil {
				return err
			}
			client, err := subs.Client(ctx, sub)
			if err != nil {
				return err
			}
			// Молча писать файл в текущий каталог нельзя: в репозитории остаётся
			// мусор. Конфиг идёт в stdout, а файл — только если путь задан явно.
			fmt.Printf("# subscription %d for %s\n%s\n", sub.ID, u.Login, client.URI)
			if client.ConfigBody == "" {
				return nil
			}
			if out := cmd.String("out"); out != "" {
				if err := os.WriteFile(out, []byte(client.ConfigBody), 0o600); err != nil {
					return fmt.Errorf("write client config: %w", err)
				}
				fmt.Printf("# config written to %s\n", out)
				return nil
			}
			fmt.Printf("# config %s\n%s\n", client.ConfigName, client.ConfigBody)
			return nil
		})
	},
}

// vlessExampleShortID — пример короткого идентификатора Reality: 8 байт hex.
const vlessExampleShortID = "0123456789abcdef"

func exampleConfig(kind string) string {
	switch kind {
	case olcrtc.Kind:
		return `{"room":"https://centraluniversity.ktalk.ru/tn45vb5adfvc","provider":"ktalk","transport":"datachannel","dns":"8.8.8.8:53","mimo":"CU / ktalk"}`
	case hysteria.Kind:
		return `{"listen":":443","domain":"vpn.example.com","acme_email":"admin@example.com","obfs_password":"change-me-please","up_mbps":100,"down_mbps":500}`
	case vless.Kind:
		// Ключи Reality печатает `xray x25519` (или кнопка в админке): приватный
		// остаётся на сервере, публичный уходит в клиентские URI.
		return `{"port":8443,"sni":"cu3rd.ru","dest":"cu3rd.ru:443","private_key":"<xray x25519 private>",` +
			`"public_key":"<xray x25519 public>","short_ids":["` + vlessExampleShortID + `"],` +
			`"flow":"xtls-rprx-vision","fingerprint":"chrome","public_host":"<публичный IP узла>"}`
	default:
		return "{}"
	}
}
