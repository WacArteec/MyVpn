# Эксплуатация: компоненты, CI и доставка

Панель и агент узла живут в одном Go-модуле и собираются из одного
`Dockerfile` двумя таргетами. Чтобы правка шаблона дашборда не перезапускала
туннели на всех узлах, CI определяет **компоненты** по diff'у: собирает и
раскатывает только то, что изменилось.

## Компоненты

| компонент | образ | приложения self-service | что внутри |
| --- | --- | --- | --- |
| `web` | `git.cu3rd.ru/cu3rd/vpn-web` | `web` | панель: `web/`, `routers/`, `models/`, `services/auth`, `services/bot`, `services/subscription`, `modules/crypto`, `modules/ratelimit` |
| `node` | `git.cu3rd.ru/cu3rd/vpn-node` | `node`, `node-nxs`, `node-xgrm` | агент: `services/agent/` (супервизор движков, счётчики, спул, TLS) |

Общее (правка пересобирает **оба** компонента):

- сборка и пайплайн — `go.mod`, `go.sum`, `main.go`, `Dockerfile`,
  `.dockerignore`, `Makefile`, `build/`, `.ci/`, `.forgejo/`;
- пакеты, которые линкуются в оба бинаря (факт из `go list -deps`):
  `cmd/` (один Go-пакет на оба подкомандника), `modules/setting`,
  `services/nodeapi`;
- `services/protocol/` — контракт панель↔агент: драйвер рендерит `ServerSpec`
  (`Engine`, `ConfigBody`, `Env`, `KeysFile`, `StatsAddr`), который агент
  исполняет. Агент этот пакет не импортирует, но правка драйвера меняет то,
  что он запускает, поэтому узел нельзя оставлять на старом теге.

Модель БД (`models/`, миграции) в образ агента не попадает — это только
панель.

Карта компонентов — в `.ci/changes.py`; напечатать её:

```bash
make components
```

Файлы, которых нет в карте (новый каталог верхнего уровня), считаются общими:
детект пересоберёт всё и напишет `warning: … is not in the component map`. Так
новый пакет не может молча не доехать до прода. После добавления каталога
внесите его в карту и обновите таблицу выше.

## Как CI решает, что собирать

Job `detect` запускает `.ci/changes.py`. Скрипт берёт список изменённых путей
и раскладывает их по компонентам:

- `pull_request` — diff от точки ветвления (`git merge-base`), чужие коммиты
  master в diff не попадают;
- `push` — diff `before..head`;
- force-push или неизвестный `before` — пересобирается всё;
- `workflow_dispatch` — diff с родителем выбранного коммита.

Дальше: общий путь → оба компонента, `services/agent/**` → только `node`,
`web/**`/`routers/**`/`models/**` и т.п. → только `web`.

Пример лога прогона:

```
changed paths: 1
web: unchanged
node: changed
images=["node"]
apps=["node", "node-nxs", "node-xgrm"]
deliveries (proposed by self-service, one PR per app):
  deploy: vpn-prod-node 4f2c1ab9d0e3
  deploy: vpn-prod-node-nxs 4f2c1ab9d0e3
  deploy: vpn-prod-node-xgrm 4f2c1ab9d0e3
```

Эти две строки (`images`, `apps`) — матрицы джобов `publish` и `deliver`:
`docker build --target $image` и по одному вызову
`actions/deploy@master` на приложение. Имя доставки генерирует
self-service-service, руки его не пишут.

Тесты (`test`) всегда идут по всему модулю и не зависят от детекта.

## Локально — то же, что в CI

```bash
make pr            # fmt-check (gofumpt) + go vet + go test ./... — гейт CI
make pr-go         # плюс golangci-lint, tidy-check и govulncheck (медленнее)
make build-web     # docker build --target web  (VERSION=IMAGE_TAG, по умолчанию dev)
make build-node    # docker build --target node
make image         # оба таргета
make detect        # что CI собрал бы и доставил для origin/master..HEAD
make detect DETECT_BASE=origin/master DETECT_HEAD=HEAD
```

Сборка образа и раскатка в CI — те же цели: `make publish-web`,
`make publish-node` (логин в registry берут на себя, токен — из env
`REGISTRY_TOKEN`/`REGISTRY_USER`), тег — `IMAGE_TAG=$(git rev-parse HEAD)`.
Тег всегда 40 hex: агент сверяет версию с панелью в heartbeat, короткие теги
там не проходят.

Слои BuildKit живут в docker-демоне раннера (`homelab-docker`), поэтому между
прогонами кэш переиспользуется: в логе видно `CACHED` на `go mod download` и
на стадии движков. Пропуск компонента экономит не только сборку, но и
раскатку — по одному прогону и одному PR на приложение.

## Добавить узел

1. Приложение в `cu3rd/self-service`: `projects/vpn.yaml` → `apps: node-<имя>`
   (тот же образ `git.cu3rd.ru/cu3rd/vpn-node`, `port: null`, `Recreate`,
   `emptyDirs: {state: /var/lib/vpn-node}`, свои `variables`/`secrets`).
2. Строка в `.ci/apps.json`:

   ```json
   {"node": ["node", "node-nxs", "node-xgrm", "node-<имя>"]}
   ```

3. Всё. `ci.yml` не меняется: detect отдаст в матрицу ещё одно имя, доставка
   `deploy: vpn-prod-node-<имя> <sha>` создастся сама.

Приложения не должны повторяться в `.ci/apps.json` — скрипт падает, если имя
встретилось дважды (две доставки одного приложения в одном прогоне
конфликтуют в self-service).

## Что осталось за CI

Руками: добавление узла и эндпоинта, порты, сертификаты, проверка транспорта
и учёта трафика. CI только собирает образы и просит self-service обновить
тег; сам он в кластер не ходит.

## Управление доступом к панели

Правило одно — `services/auth/access.Decide`; настройки лежат в таблице
`settings`:

| ключ | значения | по умолчанию |
| --- | --- | --- |
| `access_mode` | `open` или `restricted` | `open` |
| `access_teams` | команды Forgejo `org/team`, через запятую или построчно | пусто |

- `open` — входит любой успешно аутентифицированный через git.cu3rd.ru
  (поведение панели до появления настройки);
- `restricted` — админы и superadmin проходят всегда; остальные — только при
  членстве хотя бы в одной команде из `access_teams` либо с живым
  приглашением в cookie (`/invite/{token}`).

Правило применяется в трёх местах: в callback до `user.Upsert` (отказ = 403 и
нового аккаунта в базе нет), в middleware на каждом запросе (переключение
режима действует со следующего клика, отдельно отзывать сессии не нужно) и на
фиде `/s/{token}` — там судится владелец токена, поэтому ссылки разрешённых
пользователей продолжают работать без перевыпуска.

### Добавить команду

`/admin/settings` → «Разрешённые команды Forgejo» → `cu3rd/vpn-users` (можно
несколько, по одной в строке) → «Сохранить». Сохраняет только superadmin,
изменение пишется в `audit_log` (`settings.update` с `access_mode` и числом
команд). Опечатка вида `vpn-users` без `org/` отклоняется формой — иначе
список молча оказался бы пустым.

### Forgejo API

`VPN_FORGEJO_URL` (по умолчанию `https://git.cu3rd.ru`) и сервисный токен
`VPN_FORGEJO_TOKEN` с правом `read:organization`. Команда `org/team`
разрешается через `GET /api/v1/orgs/{org}/teams` (кэш 10 минут), членство —
через `GET /api/v1/teams/{id}/members/{login}` (кэш 5 минут на пару
login/team). На странице настроек видно состояние API («доступен» /
«недоступен») — без токена.

Если API недоступен: в `open` доступ не блокируется, в лог уходит WARN; в
`restricted` — fail-closed, не-админы получают 403 (админы проходят всегда).
Отказ пишется в лог строкой `panel access denied` с логином и причиной, без
токенов и cookie.

## VLESS + Reality

### Что это

VLESS поверх Reality: TCP-соединение на порт узла выглядит как обычный визит на
чужой TLS-сайт (`dest`/`sni`), своего сертификата у узла нет. Клиент получает
UUID, сервер — пару x25519 и короткие идентификаторы.

Конфигурация эндпоинта (jsonb, таблица `endpoints`):

```json
{
  "port": 8443,
  "sni": "cu3rd.ru",
  "dest": "cu3rd.ru:443",
  "private_key": "<xray x25519 private>",
  "public_key": "<xray x25519 public>",
  "short_ids": ["0123456789abcdef"],
  "flow": "xtls-rprx-vision",
  "fingerprint": "chrome",
  "public_host": "109.120.137.209"
}
```

- `private_key` — только в конфигурации эндпоинта в БД. Правило владельца:
  секреты транспорта не живут ни в env, ни в манифестах, ни в git.
- `public_key` уходит в клиентские URI (`pbk=`), `short_ids` — в `sid=`.
- `public_host` — адрес, который клиент будет набирать. Пусто — клиент пойдёт
  на `sni`, а это адрес кластерного traefik, не узла; для узлов задавай явно.
- `flow` и `fingerprint` подставляются по умолчанию (`xtls-rprx-vision`,
  `chrome`), если в конфигурации их нет.
- Узловая раскладка SNI и публичного IP: grm — `cu3rd.ru` / `109.120.137.209`,
  nxs — `git.cu3rd.ru` / `85.192.48.255`, xgrm — `drive.cu3rd.ru` /
  `31.77.148.190`. Для каждого узла `dest` — это тот же домен с `:443`;
  `public_host` — IP этого узла. Значения SNI/dest — именно пара для маскировки,
  не публичный адрес подключения клиента.

### Пара ключей Reality

Считается на сервере панели (`crypto/ecdh`, X25519) — кнопкой
«Сгенерировать ключи Reality» в форме эндпоинта или вручную бинарём движка:

```bash
xray x25519
# PrivateKey: …   <- в private_key
# Password (PublicKey): …   <- в public_key
```

Панель сверяет пару при сохранении: `public_key`, не выведенный из
`private_key`, отклоняется. Склеенная из двух генераций пара проходит проверки
формы и молча ломает рукопожатие у всех клиентов.

### Добавить эндпоинт

В админке: `/admin/endpoints` → «Новая точка доступа», протокол `vless`,
блок «Reality / VLESS» — порт, SNI, dest, отпечаток, flow, shortId, публичный
адрес; кнопка генерации ключей кладёт пару в JSON-конфигурацию.

То же из CLI внутри пода панели (значения секретов не печатать в терминал
общего доступа):

```bash
kubectl -n cu3rd-vpn-prod exec deploy/vpn-prod-web -- /app/vpn admin endpoint \
  --node grm --name "CU grm vless" --protocol vless --enable \
  --config '{"port":8443,"sni":"cu3rd.ru","dest":"cu3rd.ru:443",
             "private_key":"<private>","public_key":"<public>",
             "short_ids":["0123456789abcdef"],"flow":"xtls-rprx-vision",
             "fingerprint":"chrome","public_host":"109.120.137.209"}'
```

Шаги после создания:

1. Открыть TCP-порт в фаерволе узла: `hosts/firewall.toml` → `tcp_public`
   нужного узла, затем `python3 hosts/render.py` и
   `scripts/apply.sh <узел> --confirm` (репо `pxc1984/homelab`). Без этого
   движок жив, а клиент не подключается — соединение режет nftables.
2. Убедиться, что агент получил конфигурацию: `state=running` и heartbeat
   online (`/admin/endpoints`, `kubectl -n cu3rd-vpn-prod logs deploy/vpn-prod-node`).
3. Проверить клиентом с **другой** ноды (см. «Проверка»): клиент на той же
   ноде, где эндпоинт, упирается в hairpin и висит в `connecting`.

### Порты и SNI

- Порт по умолчанию `8443/TCP`; контейнер работает под UID 10001, поэтому
  порты ниже 1024 недоступны.
- Один порт — один эндпоинт на узле. Два vless-эндпоинта на одной ноде должны
  иметь разные порты (и оба открыты в фаерволе).
- `dest`/`sni` должны быть доступны с самого узла: `curl -s -o /dev/null -w
  '%{http_code}' https://cu3rd.ru` с ноды должен вернуть `200`/`301`. Если
  узел не видит dest, Reality не отдаст ничего, кроме обрыва.
- SNI `cu3rd.ru` отдаётся traefik'ом кластера с валидным сертификатом на всех
  публичных IP узлов.

### Учёт трафика

Движок считает байты по клиенту (`email` в конфигурации xray = UUID
креденшела). Агент раз в тик опрашивает api-инбаунд xray (`127.0.0.1:<порт>`,
gRPC `StatsService.QueryStats` с `reset: true`), превращает ответ в дельты по
UUID и отправляет их в панель тем же путём, что olcrtc и hysteria
(`usage_samples`/`usage_hours`). Порт api выбирает сам узел, поэтому в
конфигурации стоит плейсхолдер.

Счётчик клиента, которого нет среди креденшелов эндпоинта (отозванная
подписка), дропается с WARN в логе агента — трафик не приписывается наугад.

Проверить, что учёт идёт:

```bash
kubectl -n cu3rd-vpn-prod logs deploy/vpn-prod-node | grep -i xray
# в БД: последние часы по подписке
DSN=$(kubectl -n cu3rd-vpn-prod get secret vpn-prod-db -o jsonpath='{.data.VPN_DB_DSN}' | base64 -d)
kubectl -n postgres exec pg-1 -- psql "${DSN%%\?*}" -Atc \
  "select subscription_id, hour, up, down from usage_hours order by hour desc limit 5"
```

### Проверка живого транспорта

Клиентский конфиг и URI отдаёт подписка:

- `https://vpn.cu3rd.ru/s/<token>` — документ (URI + `##name`/`##ip`),
- `https://vpn.cu3rd.ru/s/<token>/link` — тот же документ файлом,
- для User-Agent `ghostlane` — только строки URI.

Проверка Xray-клиентом с **другой** ноды (например, home):

```bash
# На home запускается именно клиент: скачать подписку и запустить xray с локальным SOCKS.
# <token> — токен своей подписки; не вставлять его в shell history/публичные логи.
kubectl -n default run xray-client --restart=Never \
  --image=ghcr.io/xtls/xray-core:v26.12.22 \
  --overrides='{"spec":{"nodeSelector":{"kubernetes.io/hostname":"home"},
    "containers":[{"name":"xray-client","image":"ghcr.io/xtls/xray-core:v26.12.22",
      "command":["sh","-c","sleep 3600"],
      "resources":{"requests":{"cpu":"25m","memory":"32Mi"},"limits":{"cpu":"250m","memory":"128Mi"}}}]}}'

# Скопировать URI vless из /s/<token>, передать его во временный JSON
# config (inbound socks 127.0.0.1:1080, outbound VLESS+Reality по URI),
# затем запустить xray run -c /tmp/client.json в этом pod. Для исключения
# URI-ошибок сначала выполнить XRAY_BIN=/usr/local/bin/xray make xray-config-check.
# Затем из отдельного терминала:
kubectl -n default exec xray-client -- curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me/ip
kubectl -n default exec xray-client -- curl -s https://ifconfig.me/ip
kubectl -n default exec xray-client -- curl --socks5-hostname 127.0.0.1:1080 -o /dev/null -w '%{speed_download}\n' \
  'https://speed.cloudflare.com/__down?bytes=50000000'
kubectl -n default delete pod xray-client
```

Ожидаемо: первый запрос возвращает IP узла эндпоинта, второй — адрес самой
ноды-клиента, скорость на 50 МБ фиксируется в отчёте. Для xray-конфига можно
взять полный пример, который драйвер возвращает для клиента; он использует
те же параметры URI (`flow`, `sni`, `fp`, `pbk`, `sid`). Проверка Xray 26.10.31
и 26.12.22 на `xray run -test` входит в тесты драйвера.

### Диагностика

| симптом | что смотреть |
| --- | --- |
| эндпоинт `error`, движок перезапускается | `kubectl -n cu3rd-vpn-prod logs deploy/vpn-prod-node` — агент печатает хвост вывода xray; конфиг можно проверить `xray run -test -c` |
| эндпоинт `stopped`, «нет подписок» | в панели нет ни одной включённой подписки: движок не стартует с пустым списком клиентов |
| клиент висит в `connecting` | hairpin (клиент на той же ноде), закрытый порт в фаерволе, недоступный с узла `dest` |
| подключение есть, трафика в панели нет | api-инбаунд не отвечает (порт занят), в логе агента WARN «получить stats xray» |
| `invalid "privateKey"` в логе движка | пара Reality битая: перегенерировать кнопкой и сохранить эндпоинт |

### Тесты

```bash
go test ./services/protocol/vless/ ./services/agent/ ./services/subscription/
XRAY_BIN=/path/to/xray go test ./services/protocol/vless/ -run Xray   # проверка движком
```

`TestConfigsAcceptedByXray` рендерит серверный и клиентский конфиг драйвером и
отдаёт их настоящему `xray run -test`; без `XRAY_BIN` он пропускается, поэтому
в CI его нет.

## Маршрутизация и раздельное туннелирование

Клиенты mihomo, clash и stash получают по обычной ссылке подписки готовый
YAML-конфиг вместо URI-списка: панель выбирает формат по User-Agent, ссылка и
токен те же. URI-список и документный формат для остальных клиентов не
изменились.

Вся маршрутизация — данные в БД, а не код. Правится на `/admin/routing`:

| что | где | чем отличается |
| --- | --- | --- |
| профиль | кнопка в шапке страницы | выключенный профиль отдаёт YAML с одной группой без правил |
| группы | таблица «Группы» | `name` — имя группы в YAML; `members` — по одному в строке, `{{foreign}}` и `{{ru}}` разворачиваются в живые выходы подписки |
| списки правил | таблица «Списки правил» | slug, URL, behavior, format, интервал, целевая группа |
| правила | таблица «Правила» | порядок кнопками, тип, payload, группа; `MATCH` всегда последний |
| роль выхода | страница «Точки доступа», колонка «Выход» | `foreign` — зарубежный узел, `ru` — узел в России |

`MATCH` один и последний: панель отклоняет второй `MATCH` и добавление правил
после него — рендер ставит его в конец даже если строка пришла из середины.
Ссылка на несуществующую группу или неизвестный slug в `RULE-SET` не
сохраняется. Все изменения пишутся в журнал с действием `routing.update`.

### Списки правил

Списки не лежат в git: их тела хранятся в `routing_rule_sets` и обновляются
фоновой горутиной в панели (`services/routing`). Раз в минуту она берёт
включённые списки, у которых с `last_fetch_unix` прошло не меньше `interval_s`
(по умолчанию 12 часов), качает по HTTPS через `HTTPS_PROXY`/`NO_PROXY` из
окружения, не больше 20 МБ и 30 секунд, и присылает `If-None-Match` с прошлым
etag. На `304` тело не перезаписывается; ошибка пишется в строку (`last_status`,
`last_error`), а `last_fetch_unix` не двигается, поэтому следующий тик
повторяет попытку. Кнопка «Обновить» на странице делает то же вне расписания.

Клиенту список отдаёт `GET /rules/{slug}` без сессии и cookie — mihomo не умеет
наши сессии. Защита — лимит 120 запросов в минуту на адрес; отдаются только
включённые списки профиля, у которых уже есть тело: неизвестный, выключенный
или ещё не скачанный slug — 404. `Content-Type` по формату (`mrs` —
`application/octet-stream`, `yaml` — `text/yaml`, `text` — `text/plain`), `ETag`
считается по телу, `Cache-Control: public, max-age=<interval_s>`,
`X-Robots-Tag: noindex`.

### Роли выходов и почему нет DIRECT

`foreign` — узлы вне России (сейчас nxs и xgrm), `ru` — узлы в РФ. Группа,
которая после разворота плейсхолдеров осталась пустой (например «RU сайты», пока
нет ни одного `ru`-выхода), подставляет fallback зарубежных выходов, а не
`DIRECT`: трафик продолжает идти через туннель, и панель показывает бейдж
«пусто: нет выходов». Если пуст и сам fallback (нет ни одного `foreign`-выхода),
публичная ссылка отвечает 503 с понятным текстом, а не битым конфигом. Конфиг
проверяется настоящим mihomo: тест `TestMihomoYAMLValidatedByRealMihomo`
прогоняет `mihomo -t` по трём состояниям подписки, когда задан `MIHOMO_BIN`.

Отличие от шаблона, с которого взята структура: незаблокированный трафик
(`MATCH`) уходит не в `DIRECT`, а в группу «Остальные сайты», где первыми стоят
RU-выходы. Цель — чтобы клиент светился российским IP, а не домашним. Когда
RU-узлы появятся, достаточно перевести эндпоинты в роль `ru`: рендер и группы
уже готовы. `DIRECT` остаётся только для приватных адресов и локальной сети в
правилах, которые сидируются миграцией.

`olcrtc` в mihomo не рендерится: у клиента нет WebRTC-транспорта. Такой
эндпоинт остаётся в подписке для URI-клиентов и просто не попадает в `proxies`
YAML.

### Клиент

`GET /s/{token}` с User-Agent, содержащим `mihomo`, `clash` или `stash`,
отдаёт `text/yaml; charset=utf-8` с заголовками `Profile-Title`,
`Profile-Update-Interval: 10`, `Cache-Control: no-store` и
`X-Robots-Tag: noindex, nofollow`. В конфиге: `proxies` из hysteria2 и vless
эндпоинтов подписки, `proxy-groups` из групп профиля, `rule-providers` с
`url: https://vpn.cu3rd.ru/rules/<slug>` и `interval` из БД (только списки с
телом), `rules` из правил профиля, `MATCH` последним. `dns`, `tun`, `sniffer`
и `mixed-port` — дефолты кода, не данные.

### Тесты

```bash
go test ./models/migrations/ ./services/routing/ ./services/subscription/ ./routers/
```

Golden-файлы `services/subscription/testdata/*.golden` фиксируют тела подписки:
`document.golden` и `uri.golden` доказывают, что старые клиенты получают
байт-в-байт прежний текст, `mihomo*.golden` — YAML в трёх состояниях (нет `ru`,
один, два). После осознанного изменения рендера:
`go test ./services/subscription/ -run Golden -update`.
