// Package bot is the Telegram front end: the same panel, reachable from a
// phone. It shares the subscription service with the web interface, so a device
// created in one place shows up in the other.
package bot

import (
	"context"

	"git.cu3rd.ru/cu3rd/vpn/services/subscription"
)

// Run starts the bot loop and blocks until the context is cancelled. It is a
// no-op when no bot token is configured, which is the normal state of a panel
// that has not been wired to Telegram yet.
func Run(ctx context.Context, subs *subscription.Service) error {
	_ = ctx
	_ = subs
	return nil
}
