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
