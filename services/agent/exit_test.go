package agent

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestSocksProbeNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []byte
		want  bool
	}{
		{"fragmented", []byte{5, 2}, true},
		{"downgrade", []byte{5, 0}, false},
		{"wrong-version", []byte{4, 2}, false},
		{"truncated", []byte{5}, false},
		{"rejected", []byte{5, 255}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			body := fmt.Sprintf(`{"outbounds":[{"tag":"isp","settings":{"address":"127.0.0.1","port":%d,"user":"lab","pass":"private"}}]}`, l.Addr().(*net.TCPAddr).Port)
			done := make(chan bool, 1)
			go func() { done <- socksReady(ctx, body) }()
			l.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
			c, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			var greeting [3]byte
			if _, err := io.ReadFull(c, greeting[:]); err != nil || greeting != [3]byte{5, 1, 2} {
				t.Fatalf("greeting %v: %v", greeting, err)
			}
			for _, b := range tc.reply {
				if _, err := c.Write([]byte{b}); err != nil {
					t.Fatal(err)
				}
			}
			c.(*net.TCPConn).CloseWrite()
			if n, err := c.Read(greeting[:]); n != 0 || err != io.EOF {
				t.Fatalf("expected close without credentials, got %d bytes: %v", n, err)
			}
			if got := <-done; got != tc.want {
				t.Fatalf("ready = %v", got)
			}
		})
	}
}
