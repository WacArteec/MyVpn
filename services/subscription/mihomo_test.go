package subscription

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	routemodel "git.cu3rd.ru/cu3rd/vpn/models/routing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// updateGolden regenerates testdata/*.golden. The files are the regression
// gate of the two legacy bodies: a client that used the link before must get
// byte-identical text.
var updateGolden = flag.Bool("update", false, "rewrite golden files")

func compareGolden(t *testing.T, name string, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden %s: %v (запустите go test -update)", name, err)
	}
	assert.Equal(t, string(want), got, "тело не должно меняться: %s", name)
}

func TestFeedBodyGolden(t *testing.T) {
	feed := testFeed()
	compareGolden(t, "document.golden", feed.Body(false))
	compareGolden(t, "uri.golden", feed.Body(true))
}

func TestIsMihomo(t *testing.T) {
	tests := []struct {
		agent string
		want  bool
	}{
		{agent: "mihomo/1.19.0", want: true},
		{agent: "Mihomo/1.18.8 (clash)", want: true},
		{agent: "clash-verge/2.0.0", want: true},
		{agent: "ClashMetaForAndroid/2.11.1", want: true},
		{agent: "stash/2.4.0", want: true},
		{agent: "happ/1.0", want: false},
		{agent: "v2rayNG/1.9.0", want: false},
		{agent: "ghostlane/1.0.558", want: false},
		{agent: "", want: false},
	}
	for _, test := range tests {
		assert.Equal(t, test.want, IsMihomo(test.agent), test.agent)
	}
}

// mihomoFixture is one subscription with two foreign exits, the requested
// number of RU exits and an olcrtc endpoint that no YAML client can carry.
// Two RU exits repeat the shape of a second node behind the same TLS
// terminator: tls on, a real servername and no flow.
func mihomoFixture(ruCount int) *Feed {
	servers := []Server{
		{Name: "nxs · Hy2", Protocol: "hysteria", Role: "foreign", Proxy: map[string]any{
			"type": "hysteria2", "server": "85.192.48.255", "port": 18443,
			"password": "tok:secret", "sni": "hy.cu3rd.ru", "skip-cert-verify": true,
			"up": "100 Mbps", "down": "500 Mbps", "udp": true,
		}},
		{Name: "nxs · VLESS", Protocol: "vless", Role: "foreign", Proxy: map[string]any{
			"type": "vless", "server": "85.192.48.255", "port": 8443,
			"uuid": "b2c1f0a4-1111-4a4a-8b8b-000000000001", "network": "tcp",
			"tls": true, "udp": true, "servername": "git.cu3rd.ru",
			"client-fingerprint": "chrome", "flow": "xtls-rprx-vision",
			"reality-opts": map[string]any{"public-key": "bV4NcupQXH62pMrr1SJoR-srmJe6UYNz4bq4Bct2B28", "short-id": "0123456789abcdef"},
		}},
		{Name: "grm · olcRTC", Protocol: "olcrtc", Role: "foreign", Proxy: nil},
	}
	if ruCount > 0 {
		servers = append(servers, Server{Name: "grm · VLESS", Protocol: "vless", Role: "ru", Proxy: map[string]any{
			"type": "vless", "server": "109.120.137.209", "port": 8443,
			"uuid": "b2c1f0a4-1111-4a4a-8b8b-000000000002", "network": "tcp",
			"tls": true, "udp": true, "servername": "cu3rd.ru",
			"client-fingerprint": "chrome", "flow": "xtls-rprx-vision",
			"reality-opts": map[string]any{"public-key": "bV4NcupQXH62pMrr1SJoR-srmJe6UYNz4bq4Bct2B28", "short-id": "0123456789abcdef"},
		}})
	}
	if ruCount > 1 {
		servers = append(servers, Server{Name: "altu · VLESS", Protocol: "vless", Role: "ru", Proxy: map[string]any{
			"type": "vless", "server": "95.165.87.112", "port": 443,
			"uuid": "b2c1f0a4-1111-4a4a-8b8b-000000000003", "network": "tcp",
			"tls": true, "udp": true, "servername": "ru.vpn.cu3rd.ru",
			"client-fingerprint": "chrome",
		}})
	}
	return &Feed{Name: "CU VPN", UpdateUnix: 1700, Refresh: "10m", Used: 2048, Servers: servers}
}

func mihomoInput() MihomoInput {
	return MihomoInput{
		Profile: &routemodel.Profile{ID: 1, Name: "По умолчанию", Enabled: true, IsDefault: true},
		Groups: []*routemodel.Group{
			{Name: "Недоступные сайты", Kind: "select", Members: `["Любой доступный сервер"]`, Ordinal: 10},
			{Name: "YouTube", Kind: "select", Members: `["Недоступные сайты"]`, Ordinal: 20},
			{Name: "Telegram", Kind: "select", Members: `["Недоступные сайты", "{{ru}}"]`, Ordinal: 30},
			{Name: "RU сайты", Kind: "select", Members: `["{{ru}}"]`, Ordinal: 40},
			{Name: "Остальные сайты", Kind: "select", Members: `["{{ru}}", "{{foreign}}"]`, Ordinal: 50},
			{
				Name: "Любой доступный сервер", Kind: "fallback", Members: `["{{foreign}}"]`,
				TestURL: "https://www.gstatic.com/generate_204", IntervalS: 300, Hidden: true, Ordinal: 60,
			},
		},
		RuleSets: []*routemodel.RuleSet{
			{Slug: "youtube", Behavior: "domain", Format: "mrs", IntervalS: 43200, Enabled: true, Body: []byte("mrs")},
			{Slug: "geosite-ru", Behavior: "domain", Format: "mrs", IntervalS: 14400, Enabled: true, Body: []byte("mrs")},
			// Ещё не скачан: провайдера в файле быть не должно.
			{Slug: "ai", Behavior: "domain", Format: "mrs", IntervalS: 43200, Enabled: true},
		},
		Rules: []*routemodel.Rule{
			{Ordinal: 10, Type: "RULE-SET", Payload: "youtube", TargetGroup: "YouTube"},
			{Ordinal: 20, Type: "RULE-SET", Payload: "ai", TargetGroup: "Недоступные сайты"},
			{Ordinal: 30, Type: "DOMAIN-SUFFIX", Payload: "vk.com", TargetGroup: "RU сайты"},
			{Ordinal: 40, Type: "RULE-SET", Payload: "geosite-ru", TargetGroup: "RU сайты"},
			{Ordinal: 50, Type: "MATCH", TargetGroup: "Остальные сайты"},
		},
		RulesBaseURL: "https://vpn.test/rules/",
	}
}

type renderedConfig struct {
	Proxies []struct {
		Name string `yaml:"name"`
		Type string `yaml:"type"`
	} `yaml:"proxies"`
	ProxyGroups []struct {
		Name    string   `yaml:"name"`
		Type    string   `yaml:"type"`
		Proxies []string `yaml:"proxies"`
		URL     string   `yaml:"url"`
	} `yaml:"proxy-groups"`
	RuleProviders map[string]struct {
		Behavior string `yaml:"behavior"`
		Format   string `yaml:"format"`
		URL      string `yaml:"url"`
		Interval int    `yaml:"interval"`
		Path     string `yaml:"path"`
	} `yaml:"rule-providers"`
	Rules []string `yaml:"rules"`
}

func parseMihomo(t *testing.T, body string) renderedConfig {
	t.Helper()
	config := renderedConfig{}
	require.NoError(t, yaml.Unmarshal([]byte(body), &config), "тело обязано быть валидным YAML:\n%s", body)
	return config
}

func groupByName(t *testing.T, config renderedConfig, name string) []string {
	t.Helper()
	for _, group := range config.ProxyGroups {
		if group.Name == name {
			return group.Proxies
		}
	}
	t.Fatalf("группа %q отсутствует в конфиге", name)
	return nil
}

// TestMihomoYAMLGolden фиксирует три состояния подписки: RU-выходов ещё нет,
// один и два. Золотые файлы читает не только YAML-парсер: их же прогоняет
// настоящий mihomo в TestMihomoYAMLValidatedByRealMihomo.
func TestMihomoYAMLGolden(t *testing.T) {
	tests := []struct {
		name   string
		ru     int
		golden string
	}{
		{"нет ru", 0, "mihomo-no-ru.golden"},
		{"один ru", 1, "mihomo.golden"},
		{"два ru", 2, "mihomo-two-ru.golden"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body, err := mihomoFixture(test.ru).MihomoYAML(mihomoInput())
			require.NoError(t, err)
			compareGolden(t, test.golden, body)
		})
	}
}

func TestMihomoYAMLWithRUExit(t *testing.T) {
	body, err := mihomoFixture(1).MihomoYAML(mihomoInput())
	require.NoError(t, err)

	config := parseMihomo(t, body)
	names := make([]string, 0, len(config.Proxies))
	for _, proxy := range config.Proxies {
		names = append(names, proxy.Name)
	}
	assert.Equal(t, []string{"nxs · Hy2", "nxs · VLESS", "grm · VLESS"}, names,
		"все прокси mihomo-совместимых протоколов на месте, olcrtc — нет")

	assert.Equal(t, []string{"grm · VLESS"}, groupByName(t, config, "RU сайты"))
	assert.Equal(t, []string{"Любой доступный сервер"}, groupByName(t, config, "Недоступные сайты"))
	assert.Equal(t, []string{"nxs · Hy2", "nxs · VLESS"}, groupByName(t, config, "Любой доступный сервер"))
	assert.Equal(t, []string{"Недоступные сайты", "grm · VLESS"}, groupByName(t, config, "Telegram"))
	assert.Equal(t, []string{"grm · VLESS", "nxs · Hy2", "nxs · VLESS"}, groupByName(t, config, "Остальные сайты"))

	require.Len(t, config.RuleProviders, 2, "провайдер без тела не рендерится")
	provider := config.RuleProviders["youtube"]
	assert.Equal(t, "https://vpn.test/rules/youtube", provider.URL)
	assert.Equal(t, 43200, provider.Interval)
	assert.Equal(t, "domain", provider.Behavior)
	assert.Equal(t, "mrs", provider.Format)
	assert.Equal(t, "./rule-sets/youtube.mrs", provider.Path)
	assert.Equal(t, 14400, config.RuleProviders["geosite-ru"].Interval, "интервал из БД")

	require.NotEmpty(t, config.Rules)
	assert.Equal(t, "MATCH,Остальные сайты", config.Rules[len(config.Rules)-1], "MATCH последний")
	for _, rule := range config.Rules {
		assert.NotContains(t, rule, "RULE-SET,ai", "правило без провайдера пропущено")
	}
}

// TestMihomoYAMLWithoutRUExit проверяет деградацию: пока RU-выхода нет, группа
// «RU сайты» не остаётся пустой (mihomo такой файл не грузит), а повторяет
// fallback зарубежных выходов. DIRECT не подставляется ни при каких условиях.
func TestMihomoYAMLWithoutRUExit(t *testing.T) {
	body, err := mihomoFixture(0).MihomoYAML(mihomoInput())
	require.NoError(t, err)
	config := parseMihomo(t, body)

	assert.Equal(t, []string{"Любой доступный сервер"}, groupByName(t, config, "RU сайты"),
		"без RU-выходов группа уходит в зарубежный fallback")
	assert.Equal(t, []string{"Недоступные сайты"}, groupByName(t, config, "Telegram"))
	// Не-заблокированное уходит в зарубежные выходы только потому, что
	// российских нет: MATCH не остаётся без цели.
	assert.Equal(t, []string{"nxs · Hy2", "nxs · VLESS"}, groupByName(t, config, "Остальные сайты"))
	assert.Equal(t, "MATCH,Остальные сайты", config.Rules[len(config.Rules)-1])
	for _, group := range config.ProxyGroups {
		assert.NotEmpty(t, group.Proxies, "группа %q не должна быть пустой", group.Name)
		assert.NotContains(t, group.Proxies, "DIRECT", "пустая группа не деградирует в DIRECT")
	}
}

// TestMihomoYAMLTwoRUExits: два российских выхода попадают в «RU сайты» и в
// начало «Остальные сайты».
func TestMihomoYAMLTwoRUExits(t *testing.T) {
	body, err := mihomoFixture(2).MihomoYAML(mihomoInput())
	require.NoError(t, err)
	config := parseMihomo(t, body)

	assert.Equal(t, []string{"grm · VLESS", "altu · VLESS"}, groupByName(t, config, "RU сайты"))
	assert.Equal(t, []string{"grm · VLESS", "altu · VLESS", "nxs · Hy2", "nxs · VLESS"},
		groupByName(t, config, "Остальные сайты"))
}

// TestMihomoYAMLNoForeignExit: без единого зарубежного выхода подставлять
// нечего, и рендер обязан отказать, а не отдать файл с пустой fallback-группой.
func TestMihomoYAMLNoForeignExit(t *testing.T) {
	feed := mihomoFixture(2)
	onlyRU := make([]Server, 0, 2)
	for _, server := range feed.Servers {
		if server.Role == "ru" {
			onlyRU = append(onlyRU, server)
		}
	}
	feed.Servers = onlyRU

	_, err := feed.MihomoYAML(mihomoInput())
	assert.ErrorIs(t, err, ErrNoExit)
}

// TestMihomoYAMLValidatedByRealMihomo прогоняет три состояния подписки через
// настоящий mihomo. Без бинаря тест пропускается: YAML-парсер принимает файл,
// который движок отвергает с «use or proxies missing», поэтому проверять
// рендер нужно тем же кодом, что грузит конфиг у клиента.
func TestMihomoYAMLValidatedByRealMihomo(t *testing.T) {
	bin := os.Getenv("MIHOMO_BIN")
	tests := []struct {
		name string
		ru   int
	}{
		{"нет ru", 0},
		{"один ru", 1},
		{"два ru", 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if bin == "" {
				t.Skip("MIHOMO_BIN не задан: укажите путь к бинарю mihomo, чтобы проверить конфиг движком")
			}
			body, err := mihomoFixture(test.ru).MihomoYAML(mihomoInput())
			require.NoError(t, err)
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
			out, err := exec.Command(bin, "-t", "-f", path).CombinedOutput()
			require.NoError(t, err, "mihomo отверг конфиг:\n%s", out)
			assert.NotContains(t, string(out), "level=error", "движок не должен логировать ошибки:\n%s", out)
		})
	}
}

// TestMihomoYAMLPutsMatchLast проверяет защиту рендера: строка MATCH, которую
// админ всё же поставил в середину, уезжает в конец, а не режет правила.
func TestMihomoYAMLPutsMatchLast(t *testing.T) {
	input := mihomoInput()
	input.Rules = []*routemodel.Rule{
		{Ordinal: 10, Type: "MATCH", TargetGroup: "Остальные сайты"},
		{Ordinal: 20, Type: "DOMAIN-SUFFIX", Payload: "vk.com", TargetGroup: "RU сайты"},
	}
	body, err := mihomoFixture(1).MihomoYAML(input)
	require.NoError(t, err)
	config := parseMihomo(t, body)
	assert.Equal(t, []string{"DOMAIN-SUFFIX,vk.com,RU сайты", "MATCH,Остальные сайты"}, config.Rules)
}

// TestMihomoYAMLDisabledProfile проверяет ветку выключенного профиля: одна
// группа без правил разделения.
func TestMihomoYAMLDisabledProfile(t *testing.T) {
	input := MihomoInput{
		Profile: &routemodel.Profile{ID: 1, Name: "off", Enabled: false},
		Groups: []*routemodel.Group{{
			Name: "PROXY", Kind: routemodel.KindSelect, Members: `["{{foreign}}"]`,
		}},
		Rules:        []*routemodel.Rule{{Type: "MATCH", TargetGroup: "PROXY"}},
		RulesBaseURL: "https://vpn.test/rules/",
	}
	body, err := mihomoFixture(1).MihomoYAML(input)
	require.NoError(t, err)
	config := parseMihomo(t, body)
	assert.Equal(t, []string{"nxs · Hy2", "nxs · VLESS"}, groupByName(t, config, "PROXY"))
	assert.Empty(t, config.RuleProviders)
	assert.Equal(t, []string{"MATCH,PROXY"}, config.Rules)
	assert.False(t, strings.Contains(body, "rule-providers"), "без профиля провайдеров нет")
}

func TestCascadePinnedRules(t *testing.T) {
	f := mihomoFixture(0)
	f.Servers[1].EndpointID = 42
	in := mihomoInput()
	in.CascadeDomains = map[int64][]string{42: {"ai.test", "api.ai.test"}}
	body, err := f.MihomoYAML(in)
	require.NoError(t, err)
	rules := parseMihomo(t, body).Rules
	require.Equal(t, "AND,((NETWORK,UDP),(DOMAIN-SUFFIX,api.ai.test)),REJECT", rules[0])
	require.Equal(t, "DOMAIN-SUFFIX,api.ai.test,nxs · VLESS", rules[1])
	require.Equal(t, "DOMAIN-SUFFIX,ai.test,nxs · VLESS", rules[3])
	require.Contains(t, body, "allow-lan: false")
}
