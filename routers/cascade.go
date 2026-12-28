package routers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/cascade"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/node"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"
	"git.cu3rd.ru/cu3rd/vpn/web"
	"github.com/go-chi/chi/v5"
)

func (h *Handlers) openPolicy(l *cascade.Link) (vless.Cascade, error) {
	var p vless.Cascade
	if h.Keyring == nil {
		return p, fmt.Errorf("missing keyring")
	}
	raw, err := h.Keyring.Open(l.Payload, l.KeyID)
	if err != nil {
		return p, err
	}
	err = json.Unmarshal([]byte(raw), &p)
	return p, err
}

func (h *Handlers) entrySpec(ctx context.Context, driver protocol.Driver, ep protocol.Endpoint, creds []protocol.Credential) (protocol.ServerSpec, error) {
	l, err := cascade.Get(ctx, ep.ID)
	if err != nil {
		return protocol.ServerSpec{}, err
	}
	if l == nil {
		return driver.Server(ep, creds, protocol.ServerOptions{})
	}
	if ep.Protocol != vless.Kind {
		return protocol.ServerSpec{}, fmt.Errorf("cascade requires VLESS")
	}
	p, err := h.openPolicy(l)
	if err != nil {
		return protocol.ServerSpec{}, err
	}
	return p.Entry(ep, creds)
}

// Entry IDs are globally unique. Reuse the same ID on the other agent,
// without creating a second public endpoint or issuing subscription keys.
func (h *Handlers) appendExits(ctx context.Context, id int64, cfg *nodeapi.Config) error {
	links, err := cascade.ForExit(ctx, id)
	if err != nil {
		return err
	}
	for _, l := range links {
		ep, err := endpoint.GetByID(ctx, l.EntryID)
		if err != nil {
			return err
		}
		if !ep.Enabled {
			continue
		}
		if ep.Protocol != vless.Kind || ep.NodeID == id {
			return fmt.Errorf("invalid reverse link")
		}
		p, err := h.openPolicy(&l)
		if err != nil {
			return err
		}
		spec, err := p.Exit(json.RawMessage(ep.Config))
		if err != nil {
			return err
		}
		cfg.Endpoints = append(cfg.Endpoints, nodeapi.EndpointConfig{ReverseExit: true, StatsAddr: spec.StatsAddr, ID: ep.ID, Name: "Reverse " + ep.Name, Engine: spec.Engine, Protocol: vless.Kind, ConfigName: spec.ConfigName, ConfigBody: spec.ConfigBody})
	}
	return nil
}

func (h *Handlers) saveCascade(ctx context.Context, ep *endpoint.Endpoint, exit int64, p vless.Cascade) error {
	if _, err := p.Exit(json.RawMessage(ep.Config)); err != nil {
		return err
	}
	if ep.Protocol != vless.Kind || exit == ep.NodeID {
		return fmt.Errorf("выберите другой узел для выхода VLESS")
	}
	if _, err := node.GetByID(ctx, exit); err != nil {
		return err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	sealed, key, err := h.Keyring.Seal(string(raw))
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := endpoint.SetRole(ctx, ep.ID, endpoint.RoleForeign); err != nil {
			return err
		}
		return cascade.Save(ctx, &cascade.Link{EntryID: ep.ID, ExitID: exit, Payload: sealed, KeyID: key})
	})
}

func (h *Handlers) adminCascade(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil || h.Keyring == nil {
		h.fail(w, r, 400, "Проверьте точку входа и ключи панели")
		return
	}
	ep, err := endpoint.GetByID(ctx, id)
	if err != nil || ep.Protocol != vless.Kind {
		h.fail(w, r, 400, "Нужна точка VLESS")
		return
	}
	l, err := cascade.Get(ctx, id)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	var p vless.Cascade
	var exit int64
	if l != nil {
		p, err = h.openPolicy(l)
		if err != nil {
			h.adminError(w, r, err)
			return
		}
		exit = l.ExitID
	}
	if r.Method == http.MethodGet {
		nodes, err := node.List(ctx)
		if err != nil {
			h.adminError(w, r, err)
			return
		}
		report, err := cascade.Latest(ctx, id, exit)
		if err != nil {
			h.adminError(w, r, err)
			return
		}
		h.render(w, r, "admin/cascade.html", struct {
			DirectRU bool
			Report   *cascade.Report
			Stale    bool
			TLSName  string
			TLSPort  int
			Presets  []vless.DomainPreset
			web.Base
			Entry                       *endpoint.Endpoint
			Nodes                       []*node.Node
			Exit                        int64
			Address, ProxyUser, Domains string
			Resolver                    string
			BlockISPUDP                 bool
			Port                        int
		}{p.DirectRU, report, report == nil || time.Now().Unix()-report.Observed > 90, p.TLSName, p.TLSPort, vless.DomainPresets(), h.adminBase(w, r, "Каскад VLESS"), ep, nodes, exit, p.Proxy.Address, p.Proxy.User, strings.Join(p.Domains, "\n"), p.Resolver, p.BlockISPUDP, p.Proxy.Port})
		return
	}
	if !h.checkCSRF(w, r) {
		return
	}
	if r.PostFormValue("remove") == "yes" {
		if err := cascade.Remove(ctx, id); err != nil {
			h.fail(w, r, 400, "Сначала выключите точку входа")
			return
		}
		h.audit(ctx, r, "cascade.remove", fmt.Sprintf("endpoint:%d", id), "")
		redirectTo(w, r, "/admin/endpoints", "Каскад удалён")
		return
	}
	next, err := adminPositiveID(r.PostFormValue("exit"))
	if err != nil || next == ep.NodeID {
		h.fail(w, r, 400, "Выберите отдельный выходной узел")
		return
	}
	proxy := vless.SOCKS{Address: strings.TrimSpace(r.PostFormValue("address")), User: r.PostFormValue("user"), Pass: r.PostFormValue("password")}
	proxy.Port, _ = strconv.Atoi(r.PostFormValue("port"))
	if proxy.Pass == "" && proxy.User != "" && proxy.User == p.Proxy.User && proxy.Address == p.Proxy.Address && proxy.Port == p.Proxy.Port && exit == next {
		proxy.Pass = p.Proxy.Pass
	}
	if l == nil || next != exit || r.PostFormValue("rotate") == "yes" {
		p.UUID, err = vless.NewUUID()
		if err != nil {
			h.adminError(w, r, err)
			return
		}
	}
	p.DirectRU = r.PostFormValue("direct_ru") == "yes"
	p.TLSName = strings.ToLower(strings.TrimSpace(r.PostFormValue("tls_name")))
	p.TLSPort = 0
	if port := r.PostFormValue("tls_port"); port != "" {
		p.TLSPort, err = strconv.Atoi(port)
		if err != nil || p.TLSPort < 1 {
			h.fail(w, r, 400, "Некорректный TLS-порт")
			return
		}
	}
	p.Resolver = strings.TrimSpace(r.PostFormValue("resolver"))
	p.BlockISPUDP = r.PostFormValue("block_isp_udp") == "yes"
	p.Proxy = proxy
	p.Domains = vless.MergeDomains(r.PostFormValue("domains"), r.PostForm["preset"])
	if err := p.Validate(); err != nil {
		h.fail(w, r, 400, err.Error())
		return
	}
	if _, err := p.Exit(json.RawMessage(ep.Config)); err != nil {
		h.fail(w, r, 400, "Проверьте конфигурацию VLESS и убедитесь, что порт Mihomo отличается от порта Reality")
		return
	}
	if err := h.saveCascade(ctx, ep, next, p); err != nil {
		h.adminError(w, r, err)
		return
	}
	h.audit(ctx, r, "cascade.save", fmt.Sprintf("endpoint:%d", id), fmt.Sprintf("exit=%d", next))
	redirectTo(w, r, "/admin/endpoints", "Каскад сохранён")
}
