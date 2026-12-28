// Command stack seeds only the disposable PostgreSQL database of test-stack.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"git.cu3rd.ru/cu3rd/vpn/models/cascade"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/node"
	"git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"
	"log"
	"os"
	"syscall"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func main() {
	if len(os.Args) == 4 && os.Args[1] == "run" {
		// Only the isolated test NL may reach the private fixture IPs.
		var cfg struct {
			Outbounds []map[string]any `json:"outbounds"`
		}
		path := os.Args[3]
		raw := must(os.ReadFile(path))
		check(json.Unmarshal(raw, &cfg))
		var doc map[string]any
		check(json.Unmarshal(raw, &doc))
		for _, o := range cfg.Outbounds {
			if o["tag"] == "direct" {
				o["settings"] = map[string]any{"firewall": []any{
					map[string]any{"action": "allow", "ip": []string{"172.30.251.10/32", "172.30.251.11/32"}},
					map[string]any{"action": "block", "ip": []string{"0.0.0.0/0", "::/0"}},
				}}
			}
		}
		doc["outbounds"] = cfg.Outbounds
		check(os.WriteFile(path+".lab.json", must(json.Marshal(doc)), 0600))
		check(syscall.Exec("/usr/local/bin/xray", []string{"xray", "run", "-c", path + ".lab.json"}, os.Environ()))
		return
	}
	ctx := context.Background()
	check(setting.Load())
	if setting.DBType != "postgres" || setting.SuperAdminLogin != "stack-lab" {
		log.Fatal("not a lab database")
	}
	check(db.InitEngine(ctx))
	keys := must(crypto.NewKeyring(setting.EncKeys...))
	owner := must(user.EnsureSuperadmin(ctx, setting.SuperAdminLogin))
	ru := must(node.Create(ctx, "ru", crypto.HashToken(os.Getenv("RU_TOKEN"))))
	nl := must(node.Create(ctx, "nl", crypto.HashToken(os.Getenv("NL_TOKEN"))))
	priv, pub, err := vless.GenerateKeyPair()
	check(err)
	raw := must(json.Marshal(vless.Config{Port: 8443, PublicHost: "172.30.250.10", SNI: "site.test", Dest: "site.test:443", PrivateKey: priv, PublicKey: pub, ShortIDs: []string{"ab23456789abcdef"}}))
	ep := must(endpoint.Create(ctx, ru.ID, "lab", vless.Kind, string(raw)))
	pol := vless.Cascade{DirectRU: true, TLSPort: 9443, TLSName: "site.test", UUID: must(vless.NewUUID()), Proxy: vless.SOCKS{Address: "isp", Port: 1080}, Domains: []string{"ai.test"}, Resolver: "172.30.251.11"}
	check(pol.Validate())
	data, id, err := keys.Seal(string(must(json.Marshal(pol))))
	check(err)
	check(cascade.Save(ctx, &cascade.Link{EntryID: ep.ID, ExitID: nl.ID, Payload: data, KeyID: id}))
	check(endpoint.SetEnabled(ctx, ep.ID, true))
	must(subscription.Create(ctx, &subscription.Subscription{UserID: owner.ID, Token: os.Getenv("FEED_TOKEN")}))
	fmt.Println("lab ready")
}
