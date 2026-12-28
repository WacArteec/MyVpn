# MyVpn · быстрый старт

[Скачать ZIP с GitHub](https://github.com/WacArteec/MyVpn/archive/refs/heads/feature/local-cascade.zip) · [Пошаговое развёртывание без Git](docs/MyVpn-Deploy.md)

Распакуйте архив в новую папку. Из корня проекта на Linux x86_64 или в Ubuntu WSL2 с Docker и Compose выполните `sh deploy/prepare.sh`. В папке `myvpn-bundle.XXXXXXXX` появятся Docker-образ, шаблоны и контрольные суммы.

## Как идёт трафик

```text
Mihomo ── VLESS TLS :9443 ─────┐
                              ├─► RU ── по обратному туннелю ──► NL ─┬─► обычные сайты
Xray ──── VLESS Reality :8443 ─┘                                     └─► SOCKS5 ISP ─► AI
                                    RU :8443 ◄── соединение открывает NL
```

RU принимает клиентов. NL сам подключается к RU, поэтому на NL не нужен
открытый входящий VPN-порт. Панель на RU выдаёт подписки и управляет агентами.
Обычные домены разрешаются через DNS выхода NL, домены из списка ISP — на стороне прокси.

## Как подключиться, если панель уже работает

1. Получите доступ у администратора. Войдите в панель через Forgejo и скопируйте личную ссылку подписки вида `https://panel.example.org/s/…`. Храните её как пароль.
2. В клиенте на базе Mihomo добавьте удалённый профиль по URL, вставьте ссылку и обновите его. Клиент с User-Agent Mihomo или Clash получает YAML. В Xray-совместимом приложении импортируйте эту ссылку как подписку VLESS Reality.
3. Выберите точку MyVpn. В Mihomo включите режим правил (Rule) и разрешите TUN, если хотите направлять трафик всего устройства. Проверьте внешний IP на обычном сайте — ожидается NL.
4. Для AI-доменов в Mihomo нужен TCP. UDP к ним блокируется, приложения только с UDP могут не работать. Прямой доступ к российским сайтам через домашний IP включается отдельно. При подключении по IP без имени правило домена может не сработать.

## Что подготовить администратору

- Два VPS с Ubuntu 24.04 LTS amd64, Docker и Compose v2. Для небольшого пилота ориентир — RU с 2 vCPU и 4 ГБ RAM, NL с 1–2 vCPU и 2 ГБ RAM. Это оценка без нагрузочного замера. Учитывайте лимит трафика обоих VPS.
- На RU нужен публичный адрес, TCP 443 для панели, 8443 для Reality и 9443 для Mihomo. Направьте имена панели и входа на RU, выпустите доверенные TLS-сертификаты. NL должен иметь исходящий доступ к RU, DNS, интернету и SOCKS5.
- Нужны SOCKS5 провайдера, список доменов ISP, DNS для NL и приложение Forgejo OIDC с callback `https://panel.example.org/auth/callback`.

## Как развернуть

1. Выполните `sh deploy/prepare.sh` на ноутбуке. Передайте myvpn.tar, production.tar и SHA256SUMS из созданной папки на оба VPS. На каждом проверьте `sha256sum -c SHA256SUMS`, выполните `docker load -i myvpn.tar` и `tar -xf production.tar`. Дальше работайте из каталога production.
2. На RU скопируйте `panel.env.example` в `panel.env`, задайте права 600. Заполните URL, логин администратора, OIDC и секреты. Для пароля БД и ключа сессий дважды отдельно выполните `openssl rand -hex 32`. Для VPN_ENC_KEYS укажите `k1:` и результат `openssl rand -base64 32` без пробела. Настройте HTTPS-прокси панели на `127.0.0.1:3000` без записи ссылок подписок в логи.

```sh
docker compose --env-file panel.env -f panel.yaml up -d --wait
```

3. В панели создайте узлы RU и NL. На каждом сервере скопируйте `node.env.example` в `node.env` с правами 600, укажите URL панели и отдельный токен узла. На RU поместите в TLS_DIR файлы `fullchain.pem` и `privkey.pem`, доступные для чтения UID 65532.

```sh
# Только RU
docker compose --env-file node.env -f node.yaml -f entry.yaml up -d
# Только NL
docker compose --env-file node.env -f node.yaml up -d
```

4. Создайте выключенную точку VLESS на RU. Укажите адрес RU, порт 8443, SNI, dest, shortId и сгенерируйте ключи Reality. Оставьте выход «Зарубежный» — трафик выходит через NL. В разделе «Каскад» выберите NL, задайте имя из сертификата RU, порт 9443, SOCKS5, DNS и домены ISP. Сохраните и включите точку.
5. Разрешите доступ тестовому пользователю. Проверьте подписку, оба внешних IP, DNS, TUN и восстановление после перезапуска. Зелёный индикатор SOCKS5 подтверждает только согласование метода авторизации. Пароль и доступ к сайтам проверяйте отдельным запросом.

[Подробная инструкция, тесты и резервные копии](docs/myvpn.md)

[Подробности локального стенда](docs/development.md)

## Исходный проект cu3rd/vpn

Панель подписок и агент узла для VPN, который ходит через видеоконференции.
Транспорты — `olcrtc` поверх конференции Kontur Talk (`centraluniversity.ktalk.ru`),
`hysteria2` (QUIC) и `vless` + `Reality` (xray-core). Панель ничего не знает про
конкретный протокол: она хранит конфигурацию endpoint'а и отдаёт её драйверу.

```
                    ┌──────────────────────────────┐
   браузер ────────▶│  панель (web)                │
   Telegram ───────▶│  SSO git.cu3rd.ru, htmx      │
                    │  подписки, трафик, админка   │
                    └───────────┬──────────────────┘
                                │ GET /api/node/config   (bearer, токен узла)
                                │ POST /api/node/usage
                    ┌───────────▼──────────────────┐
                    │  агент узла (node)           │
                    │  супервизор движков          │
                    └───────────┬──────────────────┘
                                │ exec + SIGHUP
                    ┌───────────▼──────────────────┐
                    │  olcrtc (srv)  /  hysteria   │
                    └───────────┬──────────────────┘
                                │ WebRTC datachannel / QUIC
                    ┌───────────▼──────────────────┐
                    │  конференция ktalk  /  UDP   │
                    └──────────────────────────────┘
```

## Что внутри

| Пакет | Ответственность |
|---|---|
| `models/*` | хранение: пользователи, приглашения, узлы, endpoint'ы, подписки, трафик, аудит |
| `models/migrations` | версионированная схема (xorm, sqlite и postgres) |
| `modules/crypto` | AES-GCM для секретов в БД, HMAC для cookie и CSRF, токены |
| `modules/setting` | только инфраструктура из env: БД, OIDC, ключи шифрования |
| `services/auth` | OIDC-логин через git.cu3rd.ru, сессия, CSRF |
| `services/protocol` | контракт драйверов + реестр |
| `services/protocol/olcrtc` | ktalk/jitsi/telemost и т.д., транспорт datachannel |
| `services/protocol/hysteria` | hysteria2: QUIC, ACME, obfs, per-user трафик |
| `services/protocol/vless` | vless + Reality (xray-core): TCP без своего сертификата, per-user трафик по UUID |
| `services/subscription` | выпуск и отзыв устройств, рендер клиентского конфига |
| `services/nodeapi` | контракт панель ↔ агент (общий пакет, поля не расходятся) |
| `services/agent` | супервизор движков, сбор трафика, отчёт на панель |
| `services/bot` | телеграм-бот: те же подписки с телефона |
| `routers/*` | HTTP: страницы, формы, node API |
| `web/*` | embedded-шаблоны и статика (htmx, без сборки фронтенда) |

## Модель данных

- **users** — зеркало аккаунта из IdP. Роль (`user`/`admin`/`superadmin`) живёт
  только здесь: IdP не управляет правами.
- **invites** — одноразовая ссылка; роль выдаётся при первом входе, токен в БД
  хранится хешем.
- **nodes** — узел данных; токен показывается один раз, в БД — sha256.
- **endpoints** — одна конфигурация протокола на узле. Всё, что специфично для
  протокола (ссылка на конференцию, домен, obfs-пароль), лежит в `config` JSON.
  Включение и выключение — в рантайме, без редеплоя.
- **subscriptions** — устройство: секрет протокола запечатан AES-GCM, публичный
  токен, счётчики трафика.
- **usage_hours / sessions** — почасовой трафик и периоды активности: «кто
  пользовался и когда» без хранения каждого замера.
- **audit_log** — привилегированные действия.

## Безопасность

- Секреты протоколов в БД запечатаны AES-256-GCM ключом из `VPN_ENC_KEYS`.
  Дамп базы без ключа не даёт рабочих туннелей.
- Ротация ключа: добавить `k2:<base64>` **первым** в `VPN_ENC_KEYS`, перезапустить,
  перевыпустить устройства (новые секреты запечатаются `k2`), затем убрать `k1`.
- Токены узлов и приглашений хранятся только хешами; сравнение — timing-safe.
- Сессия — запечатанная cookie (HttpOnly, SameSite=Lax, Secure в проде), роль
  читается из БД на каждом запросе: понижение в правах действует сразу.
- CSRF-токен привязан к аккаунту и подписан ключом панели.
- CSP без `unsafe-inline` для скриптов, `frame-ancestors 'none'`.

## Развёртывание

Проект описан в `self-service/projects/vpn.yaml`: зона `grm`, два приложения
одного образа — `web` (панель, ingress `vpn.cu3rd.ru`) и `node` (агент, без
входящих портов).

Секреты репозитория (Actions → Secrets):

| Секрет | Как получить |
|---|---|
| `VPN_SECRET_KEY` | `openssl rand -base64 48` |
| `VPN_ENC_KEYS` | `echo "k1:$(openssl rand -base64 32)"` |
| `VPN_OIDC_CLIENT_SECRET` | из OAuth2-приложения `vpn-portal` в Forgejo |
| `VPN_NODE_TOKEN` | `vpn admin node --name grm` (печатает один раз) |
| `REGISTRY_TOKEN` | токен на push в `git.cu3rd.ru` |

Порядок первого запуска:

1. `vpn admin node --name grm` → положить токен в секрет `VPN_NODE_TOKEN`.
2. Задеплоить; панель сама создаст аккаунт `pxc1984` с ролью `superadmin`.
3. Войти через git.cu3rd.ru, открыть `/admin/endpoints` и зарегистрировать
   конференцию (или `vpn admin endpoint --node grm --name "CU ktalk" --protocol olcrtc --config '{...}' --enable`).
4. Выдать себе устройство на `/devices` — панель покажет URI и QR.

Egress: узлу нужен UDP на произвольные порты (WebRTC: JVB 10000, TURN 443/3478,
relay 49152-65535). Стандартные 80/443/TCP туннель не поднимают — проверено в
netns с заблокированным UDP. В манифесте это `extraEgress` с пустым `ports`.

### hysteria2: публичный UDP-порт и сертификат

hysteria слушает UDP, поэтому приложение `node` живёт в сетевом стеке ноды
(`values.hostNetwork: true`): порт из `listen` открывается прямо на публичном
адресе узла, Service/NodePort не нужны, и `node` остаётся без `port`. Порт
выбирай выше 1024 — контейнер работает под UID 10001.

Сертификат. Основной путь — настоящая пара, смонтированная в под узла
(cert-manager выпускает её из GitOps, см. `docs/operations.md` в репозитории
self-service). Endpoint называет пути в `tls_cert_file`/`tls_key_file`:

```bash
vpn admin endpoint --node grm --name "CU hysteria" --protocol hysteria --enable \
  --config '{"listen":":18443","domain":"hy.cu3rd.ru","public_host":"109.120.137.209",
             "obfs_password":"<секрет>","up_mbps":100,"down_mbps":500,
             "tls_cert_file":"/etc/hy-tls/tls.crt","tls_key_file":"/etc/hy-tls/tls.key"}'
```

Драйвер пишет её в `tls:` движка, а в клиентскую ссылку — только `sni=…`:
клиент проверяет сертификат обычной валидацией, `insecure` в URI нет. Пару
проверяет узел перед стартом (нет файла, ключ не подходит, срок истёк — это
ошибка endpoint'а в панели, а не падение движка), а её mtime входит в хеш
конфигурации: когда cert-manager переписал секрет, движок перезапускается сам,
без ожидания падения на истёкшем сертификате.

ACME требует 80/443 и публичного имени, которых у узла нет, поэтому без пары
остаётся самоподписанный fallback: `"insecure": true` и `domain` только для SNI.
Драйвер в этом режиме не пишет `acme:`, а ссылается на пару `cert.pem`/`key.pem`
в каталоге endpoint'а, которую выпускает агент узла по списку имён из панели
(`domain` и, если задан, `sni`): 10 лет, права 0600, перевыпуск при истечении,
порче и смене имён — но не на каждом старте движка, чтобы не рвать живые
соединения. Клиентская ссылка тогда несёт `insecure=1&allowInsecure=1`: happ
собирает outbound на xray-core и понимает `allowInsecure`, sing-box и
официальный клиент — `insecure`.

Имя в сертификате обязательно, даже при `insecure: true`: hysteria выбирает
сертификат по SNI клиента и на промахе отвечает alert `internal_error`, поэтому
пара на `localhost`/`127.0.0.1` даёт клиенту `CRYPTO_ERROR 0x150`.

`listen` держи wildcard'ом (`":18443"`), а адрес для клиентов задавай в
`public_host`: движок биндится на все интерфейсы, а клиент получает IP узла.
`obfs_password` (salamander) — в конфигурации endpoint'а в БД, не в env.

Подписка отдаётся как `hysteria2://<token>:<secret>@<host>:<port>/?sni=…&obfs=salamander&obfs-password=…#<метка>`
(`/s/{token}/link`), клиентский YAML — `/s/{token}`.

### vless + Reality

Третий транспорт: TCP-порт узла отвечает как чужой TLS-сайт (`dest`/`sni`),
своего сертификата нет. Движок — `xray` из релиза (`ARG XRAY_VERSION` в
Dockerfile), конфигурацию рендерит драйвер, учёт трафика идёт через api-инбаунд
xray по gRPC и считается по клиенту (UUID = `email` в конфигурации).

```bash
vpn admin endpoint --node grm --name "CU grm vless" --protocol vless --enable \
  --config '{"port":8443,"sni":"cu3rd.ru","dest":"cu3rd.ru:443",
             "private_key":"<xray x25519 private>","public_key":"<xray x25519 public>",
             "short_ids":["0123456789abcdef"],"flow":"xtls-rprx-vision",
             "fingerprint":"chrome","public_host":"109.120.137.209"}'
```

Порт открывается в фаерволе узла (`tcp_public`), ключи генерирует кнопка в
админке или `xray x25519`. Подробности, проверка клиентом и диагностика —
`docs/operations.md`.

## Эксплуатация

```bash
vpn migrate                       # применить миграции и выйти
vpn admin invite --role admin     # ссылка-приглашение
vpn admin promote <login> --role admin
vpn admin users                   # список аккаунтов
vpn admin node --name <node>      # зарегистрировать узел, напечатать токен
vpn admin endpoint ... --enable   # зарегистрировать конфигурацию
vpn admin sub --user <login> --endpoint <id> --label <метка>
```

Новый протокол: пакет в `services/protocol/<name>`, реализация `Driver`,
`protocol.Register` в `init`. Схема БД и панель не меняются.

## Локальная разработка

```bash
export VPN_APP_URL=http://127.0.0.1:3000
export VPN_SECRET_KEY=$(openssl rand -base64 48)
export VPN_ENC_KEYS="k1:$(openssl rand -base64 32)"
export VPN_SUPERADMIN=pxc1984
export VPN_DB_TYPE=sqlite VPN_DB_DSN=data/vpn.db
export VPN_OIDC_CLIENT_ID=... VPN_OIDC_CLIENT_SECRET=...
export VPN_OIDC_AUTH_URL=https://git.cu3rd.ru/login/oauth/authorize
export VPN_OIDC_TOKEN_URL=https://git.cu3rd.ru/login/oauth/access_token
export VPN_OIDC_USERINFO_URL=https://git.cu3rd.ru/login/oauth/userinfo
go run . web
```

## Ограничения

- Комнату в ktalk нельзя создать на лету: нужна существующая ссылка с гостевым
  доступом. Панель хранит её в конфигурации endpoint'а.
- `olcrtc` с провайдером `ktalk` есть только в ветке `feat/ktalk-engine` форка,
  версия закреплена SHA в `build/engines/go.mod`.
- Пропускная способность datachannel — единицы Мбит/с: bridge держит очередь
  сообщений и дропает старые. Для тяжёлого трафика нужен hysteria.
