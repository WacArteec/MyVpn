package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/routers"
	"git.cu3rd.ru/cu3rd/vpn/services/auth"
	"git.cu3rd.ru/cu3rd/vpn/services/bot"
	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/hysteria"
	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/olcrtc"
	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"
	"git.cu3rd.ru/cu3rd/vpn/services/subscription"
	"git.cu3rd.ru/cu3rd/vpn/web"

	"github.com/urfave/cli/v3"
)

var webCommand = &cli.Command{
	Name:  "web",
	Usage: "run the panel",
	Action: func(ctx context.Context, cmd *cli.Command) error {
		return runWeb(ctx, cmd.String("log-level"))
	},
}

func runWeb(ctx context.Context, logLevel string) error {
	setupLogger(logLevel)
	if err := setting.Load(); err != nil {
		return err
	}
	if err := db.InitEngine(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if os.Getenv("VPN_INITIAL_ACCESS") == "restricted" {
		// Only bootstrap an unset policy. Later changes belong to the admin UI.
		if _, err := db.GetEngine(ctx).Exec(`INSERT INTO settings ("key",value,updated_unix) VALUES (?,?,?) ON CONFLICT ("key") DO NOTHING`, kv.KeyAccessMode, "restricted", time.Now().Unix()); err != nil {
			return fmt.Errorf("initial access: %w", err)
		}
	}
	keyring, err := crypto.NewKeyring(setting.EncKeys...)
	if err != nil {
		return fmt.Errorf("encryption keys: %w", err)
	}
	if _, err := user.EnsureSuperadmin(ctx, setting.SuperAdminLogin); err != nil {
		return fmt.Errorf("superadmin: %w", err)
	}

	manager := auth.NewManager(keyring, crypto.NewSigner(setting.SecretKey))
	subs := subscription.New(keyring)
	if err := subs.Backfill(ctx); err != nil {
		return fmt.Errorf("subscription credentials: %w", err)
	}
	renderer := web.NewRenderer()
	// Битый шаблон должен валить старт, а не первый запрос пользователя.
	if err := renderer.ValidateAll(); err != nil {
		return fmt.Errorf("templates: %w", err)
	}
	handlers := routers.New(manager, subs, renderer, keyring)

	server := &http.Server{
		Addr:              setting.HTTPAddr,
		Handler:           handlers.Router(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	runCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The bot is part of the panel process: it shares the database and the
	// subscription service, and stops with the process.
	botDone := make(chan struct{})
	go func() {
		defer close(botDone)
		if err := bot.Run(runCtx, subs); err != nil && !errors.Is(err, context.Canceled) {
			slog.ErrorContext(runCtx, "telegram bot", "error", err)
		}
	}()

	// Списки правил маршрутизации обновляет отдельная горутина: панель их
	// только отдаёт, клиент не зависит от доступности upstream.
	routingDone := make(chan struct{})
	go func() {
		defer close(routingDone)
		handlers.Routing.Run(runCtx)
	}()

	errCh := make(chan error, 1)
	go func() {
		slog.Info("panel listening", "addr", setting.HTTPAddr, "url", setting.AppURL, "version", setting.Version)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-runCtx.Done():
	}

	slog.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return err
	}
	<-botDone
	<-routingDone
	return nil
}
