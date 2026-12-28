package cmd

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/urfave/cli/v3"
)

// Check the local panel without adding a shell or curl to the runtime image.
var healthCommand = &cli.Command{Name: "health", Usage: "check local web listener on port 3000", Action: func(ctx context.Context, _ *cli.Command) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:3000/healthz", nil)
	if err != nil {
		return err
	}
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("panel status %d", resp.StatusCode)
	}
	return nil
}}
