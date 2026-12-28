# MyVpn с нуля · ноутбук → RU и NL

Инструкция для первого запуска на двух чистых VPS с Ubuntu Server 24.04 LTS x86_64. [Скачать ZIP MyVpn с GitHub](https://github.com/WacArteec/MyVpn/archive/refs/heads/feature/local-cascade.zip). Git не требуется ни на ноутбуке, ни на VPS. Ветка **feature/local-cascade**. В master этой сборки нет. Используйте файлы deploy/production. Старые примеры cu3rd из нижней части README к этому запуску не относятся.

Ноутбук нужен для сборки и SSH. После установки он может быть выключен. Никаких ключей от серверов в GitHub добавлять не нужно.

```text
Ноутбук ── SSH ──► RU и NL (только настройка)
Браузер ── HTTPS 443 ──► RU / Nginx ─► панель ─► PostgreSQL
Mihomo ── TLS 9443 ──┐
                     ├─► RU ── по обратному туннелю ──► NL ─┬─► обычные сайты
Xray ─ Reality 8443 ─┘                                      └─► SOCKS5 ─► AI
                         RU :8443 ◄── туннель устанавливает NL
```

## 1. Подготовить доступы

- По одному публичному IPv4 на RU и NL, пользователь SSH с sudo или root, ключ и доступ к консоли хостера. 2 ГБ на RU — пилотная конфигурация. Сборку выполняйте на ноутбуке. Контролируйте память и диск.
- В DNS домена создайте две записи **A**. И panel, и vpn указывают на IPv4 RU. В примерах замените **panel.example.org** и **vpn.example.org** своими именами. Выключите проксирование DNS-провайдера для этих имён. Уберите ошибочные AAAA, если IPv6 не настроен. Домен NL не требуется.
- В сетевом экране хостера разрешите на обоих VPS SSH с вашего адреса на фактическом порту. На RU разрешите извне TCP 80, 443, 8443, 9443. На NL входящие VPN-порты не нужны. Не открывайте 3000 и 5432. Если включён UFW, разрешите нужные порты также там. Не перекрывайте SSH. Исходящий доступ нужен обоим узлам, в том числе NL → RU на TCP 443 и 8443, к DNS и к провайдеру SOCKS5. Проверьте правила хостера отдельно от UFW, поскольку Docker публикует порты через собственные правила.
- Для администратора нужен аккаунт на доверенном Forgejo и возможность зарегистрировать OAuth2-приложение. GitHub для загрузки кода и Forgejo для входа в панель — два отдельных доступа. Не используйте чужой логин администратора, секреты или ключи из примеров.
- Для запуска каскада нужны адрес и порт SOCKS5, способ авторизации, список доменов. Если доступ по списку IP, разрешите исходящий IP NL. Если прокси нет, остановитесь перед шагом 8. Не подставляйте фиктивный адрес.
- Используйте доверенный ноутбук. У человека с root на RU есть доступ к секретам панели. Владелец сам вводит свои пароли. Дайте другу отдельный временный ключ SSH и доступ на чтение к MyVpn, если репозиторий закрыт. После настройки отзовите временные доступы. Не отправляйте .env, токены, QR и ссылки подписки в чаты.

## 2. Ноутбук · терминал и сборка

Скачайте [ZIP ветки feature/local-cascade](https://github.com/WacArteec/MyVpn/archive/refs/heads/feature/local-cascade.zip) через браузер. Для закрытого репозитория войдите в GitHub под аккаунтом с доступом. Если скачали ZIP раньше, загрузите свежий архив. В корне после распаковки должны быть deploy/prepare.sh и docs/MyVpn-Deploy.md.

Используйте Linux x86_64 с Bash или Windows с Ubuntu в WSL2 и интеграцией Docker Desktop. Для ARM используйте машину сборки Linux x86_64. Установите Docker с Compose v2 по шагу 3, если его ещё нет. Команды установки Docker в шаге 3 выполняются от root на Ubuntu 24.04, затем вернитесь к обычному пользователю.

В первой строке с ZIP укажите настоящий путь. В WSL пример пути — /mnt/c/Users/ИМЯ/Downloads/MyVpn-feature-local-cascade.zip. Распакуйте в новый каталог Linux, не поверх старой версии.

```bash
sudo apt update
sudo apt install -y unzip openssh-client openssl coreutils findutils tar
ZIP="$HOME/Downloads/MyVpn-feature-local-cascade.zip"
DEST=$(mktemp -d "$HOME/myvpn.XXXXXXXX")
unzip -q "$ZIP" -d "$DEST"
cd "$DEST"/MyVpn-*/
docker version
docker compose version
docker info --format '{{.Architecture}}'
sh deploy/prepare.sh
```

Если архив уже распакован, откройте терминал в папке с README.md, go.mod и deploy и выполните только `sh deploy/prepare.sh`. Нужны работающий Docker, Compose и интернет для первой сборки. Go, Git и Make на ноутбуке для этой команды не требуются. Если Docker требует sudo, выполните `sudo sh deploy/prepare.sh` и затем `sudo chown -R "$(id -u):$(id -g)" ./myvpn-bundle.XXXXXXXX`, подставив точное имя созданной папки.

Скрипт проверит Compose, соберёт образ и напечатает версию zip-… и строку Bundle ready. Сохраните версию для сверки на VPS. Это отпечаток исходников. При повторном запуске создаётся новая папка. В следующей команде замените пример на каталог из последней строки вывода.

```bash
cd ./myvpn-bundle.XXXXXXXX
sha256sum -c SHA256SUMS
```

Ожидайте два OK. Скопируйте на оба VPS файлы из **одной** сборки. В production.tar находятся только шаблоны и Compose. Реальные пароли задаются позже на VPS.

В этом же терминале замените два адреса и логины. При нестандартном порте задайте его через ~/.ssh/config для каждого хоста. При первом входе сверьте отпечатки SSH с консолью хостера. Если ключ не выбран автоматически, добавьте его через ssh-add либо IdentityFile в SSH config.

```bash
RU=ubuntu@203.0.113.10
NL=ubuntu@198.51.100.20
ssh "$RU" 'hostname; uname -m; cat /etc/os-release'
ssh "$NL" 'hostname; uname -m; cat /etc/os-release'
scp myvpn.tar production.tar SHA256SUMS "$RU":~/
scp myvpn.tar production.tar SHA256SUMS "$NL":~/
```

Откройте две отдельные вкладки SSH. В каждой используйте фактический адрес, например ssh ubuntu@203.0.113.10. Подпишите вкладки RU и NL. Далее команды выполняются последовательно. При ошибке остановитесь и проверьте её перед следующим блоком.

## 3. Оба VPS · установка

Выполните на каждом VPS из домашнего каталога пользователя, которому передали файлы. Здесь и далее команды на VPS выполняются от root. Если вошли как root, пропустите sudo -i. Для нестандартного домашнего каталога замените путь SRC вручную.

```bash
sudo -i
SRC=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)
cd "$SRC"
sha256sum -c SHA256SUMS
uname -m
free -h
df -h /
ss -lnt
```

Оба файла должны получить OK, архитектура x86_64. На RU порты 80, 443, 8443, 9443 и 3000 должны быть свободны до установки. Если на сервере уже есть сайты или контейнеры, сначала согласуйте конфигурацию с владельцем. Ниже сценарий для чистой Ubuntu. При установленном Docker с Compose v2 пропустите добавление репозитория Docker.

```bash
apt update
apt install -y ca-certificates curl openssl nano dnsutils
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable" > /etc/apt/sources.list.d/docker.list
apt update
apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
docker compose version
```

[Установка Docker для Ubuntu](https://docs.docker.com/engine/install/ubuntu/). Если запускаете этот блок на машине сборки, он рассчитан на Ubuntu 24.04 и права root, после установки вернитесь к своему пользователю.

На обоих VPS продолжите в том же сеансе root.

```bash
cd "$SRC"
docker load -i myvpn.tar
docker run --rm --network none myvpn:local --version
install -d -m 700 /opt/myvpn
tar -xf production.tar -C /opt/myvpn
cd /opt/myvpn/production
umask 077
dig +short A panel.example.org
dig +short A vpn.example.org
```

Замените примеры имён на реальные. Оба ответа должны содержать RU IPv4. После переподключения повторяйте sudo -i, cd /opt/myvpn/production и umask 077.

## 4. Только RU · HTTPS и сертификат Mihomo

Укажите настоящие имена и email один раз в этом сеансе. Используем два отдельных сертификата. Ключ панели останется у Nginx. HTTP нужен для автоматического продления через webroot.

```bash
PANEL=panel.example.org
VPN=vpn.example.org
EMAIL=admin@example.org
apt install -y nginx certbot
install -d -m 755 /var/www/myvpn
cat >/etc/nginx/sites-available/myvpn <<EOF
server {
    listen 80;
    server_name $PANEL $VPN;
    access_log off;
    location /.well-known/acme-challenge/ { root /var/www/myvpn; }
    location / { return 404; }
}
EOF
ln -s /etc/nginx/sites-available/myvpn /etc/nginx/sites-enabled/myvpn
nginx -t && systemctl enable --now nginx && systemctl reload nginx
certbot certonly --webroot -w /var/www/myvpn --cert-name myvpn-panel -d "$PANEL" -m "$EMAIL" --agree-tos --non-interactive
certbot certonly --webroot -w /var/www/myvpn --cert-name myvpn-entry -d "$VPN" -m "$EMAIL" --agree-tos --non-interactive
certbot certificates
```

Проверьте, что оба сертификата выпущены. Следующий блок добавляется один раз. Обратные слеши перед переменными Nginx обязательны. Логи запросов отключены, поскольку URL подписки содержит ключ доступа. Не перенаправляйте запросы со ссылкой подписки по HTTP.

```bash
cat >>/etc/nginx/sites-available/myvpn <<EOF
server {
    listen 443 ssl;
    server_name $PANEL;
    ssl_certificate /etc/letsencrypt/live/myvpn-panel/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/myvpn-panel/privkey.pem;
    access_log off;
    error_log /var/log/nginx/myvpn-error.log crit;
    client_max_body_size 16m;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_read_timeout 120s;
    }
}
EOF
nginx -t && systemctl reload nginx
install -d -m 755 /etc/letsencrypt/renewal-hooks/deploy
cat >/etc/letsencrypt/renewal-hooks/deploy/myvpn <<'EOF'
#!/bin/sh
set -eu
case "$RENEWED_LINEAGE" in
  /etc/letsencrypt/live/myvpn-panel)
    nginx -t && systemctl reload nginx ;;
  /etc/letsencrypt/live/myvpn-entry)
    install -d -o root -g 65532 -m 0750 /etc/myvpn/tls
    for f in fullchain.pem privkey.pem; do
      install -o root -g 65532 -m 0640 "$RENEWED_LINEAGE/$f" "/etc/myvpn/tls/$f"
    done
    cd /opt/myvpn/production
    if test -f node.env; then
      docker compose --env-file node.env -f node.yaml -f entry.yaml restart agent
    fi ;;
esac
EOF
chmod 700 /etc/letsencrypt/renewal-hooks/deploy/myvpn
RENEWED_LINEAGE=/etc/letsencrypt/live/myvpn-entry /etc/letsencrypt/renewal-hooks/deploy/myvpn
ls -ln /etc/myvpn/tls
systemctl enable --now certbot.timer
certbot renew --dry-run
```

Ожидайте два файла с группой 65532, без доступа для остальных. После продления сертификата входа агент RU кратко перезапустится. До запуска панели возможен HTTP 502. [Документация Certbot](https://eff-certbot.readthedocs.io/en/stable/using.html#renewing-certificates).

## 5. Браузер · подготовить вход владельца

На доверенном сервере Forgejo войдите как владелец, откройте настройки аккаунта → приложения → создание OAuth2-приложения. Укажите MyVpn, тип confidential, точный Redirect URI https://panel.example.org/auth/callback со своим именем панели, без завершающего слеша. Сохраните Client ID и Client Secret в менеджере паролей. Нужны области openid, profile и email и поле preferred_username. [Документация Forgejo](https://forgejo.org/docs/latest/user/authentication/oauth2-provider/).

Если нет доступа к такому провайдеру, остановитесь здесь. В этой версии локального входа по паролю нет. Регистрация приложения OAuth не требует изменения исходного репозитория.

## 6. Только RU · панель

Выполните один раз. Генератор не перезаписывает существующий файл. Для редактирования в nano сохраните Ctrl+O, Enter, выйдите Ctrl+X.

```bash
cd /opt/myvpn/production
umask 077
if test ! -e panel.env; then
  sed -e "s/^DB_PASSWORD=.*/DB_PASSWORD=$(openssl rand -hex 32)/" \
      -e "s/^VPN_SECRET_KEY=.*/VPN_SECRET_KEY=$(openssl rand -hex 32)/" \
      -e "s|^VPN_ENC_KEYS=.*|VPN_ENC_KEYS=k1:$(openssl rand -base64 32)|" \
      panel.env.example > panel.env
fi
chmod 600 panel.env
nano panel.env
```

Заполните следующие строки. Оставьте сгенерированные DB_PASSWORD, VPN_SECRET_KEY и VPN_ENC_KEYS без изменений. Замените git.example.org на ваш доверенный Forgejo. Если значение секрета содержит знак доллара, используйте одинарные кавычки Compose. VPN_ALERT_CHAT_ID оставьте пустым.

```dotenv
VPN_APP_URL=https://panel.example.org
VPN_SUPERADMIN=точный_логин_владельца_в_Forgejo
VPN_OIDC_CLIENT_ID=значение_из_приложения
VPN_OIDC_CLIENT_SECRET=секрет_из_приложения
VPN_OIDC_AUTH_URL=https://git.example.org/login/oauth/authorize
VPN_OIDC_TOKEN_URL=https://git.example.org/login/oauth/access_token
VPN_OIDC_USERINFO_URL=https://git.example.org/login/oauth/userinfo
```

Сохраните защищённую резервную копию panel.env у владельца. Без исходного VPN_ENC_KEYS восстановить зашифрованные настройки из БД не получится.

```bash
docker compose --env-file panel.env -f panel.yaml config --quiet
docker compose --env-file panel.env -f panel.yaml up -d --wait
docker compose --env-file panel.env -f panel.yaml ps
docker compose --env-file panel.env -f panel.yaml exec -T panel /app/vpn health
curl -fsS https://panel.example.org/healthz
```

Замените домен в curl. Ожидается HTTP 200 и здоровые контейнеры панели и БД. Проверьте этот URL с NL и ноутбука. Если доступ есть извне, но RU не может подключиться к собственному адресу, проверьте маршрутизацию публичного адреса у хостера. Агент RU тоже обращается к панели по HTTPS.

Откройте https://panel.example.org/ и войдите через Forgejo. Проверьте доступ владельца к /admin/nodes. Изначально доступ ограничен. Не открывайте регистрацию для всех, чтобы обойти ошибку авторизации.

## 7. Браузер и оба VPS · агенты

В /admin/nodes создайте RU и NL. Каждый токен показывается один раз. Сохраните отдельно. Не передавайте NL файл panel.env или токен RU. На каждом VPS выполните следующее.

```bash
cd /opt/myvpn/production
umask 077
test -e node.env || cp node.env.example node.env
chmod 600 node.env
nano node.env
```

На обоих замените VPN_PANEL_URL на https://panel.example.org со своим доменом. В VPN_NODE_TOKEN вставьте токен конкретного узла. На RU оставьте REALITY_PORT=8443, MIHOMO_PORT=9443, TLS_DIR=/etc/myvpn/tls. На NL эти поля игнорируются.

**Только RU**

```bash
docker compose --env-file node.env -f node.yaml -f entry.yaml config --quiet
docker compose --env-file node.env -f node.yaml -f entry.yaml up -d
docker compose --env-file node.env -f node.yaml -f entry.yaml logs --tail 20 agent
```

**Только NL**

```bash
docker compose --env-file node.env -f node.yaml config --quiet
docker compose --env-file node.env -f node.yaml up -d
docker compose --env-file node.env -f node.yaml logs --tail 20 agent
```

Подождите до минуты. В панели должны обновляться оба узла. Порты VPN начнут обслуживать клиентов после включения точки. На NL отдельную точку для пользователей не создавайте.

## 8. Браузер · точка и каскад

1. На RU получите shortId командой `openssl rand -hex 8`. Откройте /admin/endpoints/new. Создайте точку MyVpn, узел RU, протокол vless. Оставьте выключенной до настройки каскада. Поля Egress-прокси и исключений оставьте пустыми.
2. Укажите порт 8443, публичный адрес узла — IPv4 RU без схемы и порта. Отпечаток chrome, flow xtls-rprx-vision, shortId — полученные 16 шестнадцатеричных символов. Используйте созданные формой ключи Reality или нажмите «Сгенерировать ключи Reality» один раз. Не стирайте JSON, не публикуйте приватный ключ.
3. Для Reality нужна доступная с RU цель TLS. Можно использовать свой HTTPS-сайт с TLS 1.3 и HTTP/2. Например, для принадлежащего вам site.example.org задайте SNI site.example.org и dest site.example.org:443. Замените пример реальным именем. Проверьте с RU командой ниже. Ищите TLSv1.3, ALPN protocol: h2 и Verify return code: 0. Не указывайте в dest сам вход 8443 и не используйте административную панель как цель.

```bash
SITE=site.example.org
openssl s_client -connect "$SITE:443" -servername "$SITE" -verify_hostname "$SITE" -alpn h2 -tls1_3 </dev/null
```

4. Сохраните точку. В /admin/endpoints оставьте роль выхода «Зарубежный», откройте «Каскад». Выберите выход NL. Имя TLS — vpn.example.org из сертификата RU, порт TLS — 9443.
5. Введите SOCKS5 без схемы в поле хоста, отдельно порт, логин и пароль. Без авторизации оставьте оба поля пустыми. Выберите готовые наборы OpenAI, Anthropic, Gemini по необходимости или добавьте домены по одному на строку без URL и звёздочек. Включите хотя бы один домен. Поддомены учитываются автоматически. Отдельный список Google Accounts может затронуть другие приложения.
6. Для DNS прямого выхода задайте доступный с NL резолвер, например https://1.1.1.1/dns-query для DoH, если этот сервис вам подходит. С явным DNS используются A-записи. Пустое поле оставляет системный DNS NL. Домены из списка ISP разрешает SOCKS5. Если провайдер не поддерживает UDP, отметьте блокировку UDP для SOCKS5. Опцию домашнего IP для российских ресурсов при первом запуске оставьте выключенной.
7. Сохраните каскад и включите точку. Через 30–90 секунд проверьте состояние на странице «Каскад». Оба Xray должны работать. Проверка SOCKS подтверждает только согласование метода авторизации. Она не проверяет пароль, внешний IP или доступ к сайту.

## 9. Ноутбук и телефон · подключение

- Пользователь входит под своей учётной записью, которой разрешён доступ. На главной странице панели / скопируйте личную ссылку вида https://panel.example.org/s/… . В /devices видны устройства и доступен перевыпуск ссылки. Не публикуйте ссылку и не вставляйте её в сторонние конвертеры.
- В приложении на базе Mihomo добавьте удалённый профиль по URL, обновите и активируйте его. Загрузку выполняйте самим клиентом с User-Agent Mihomo или Clash, чтобы панель вернула YAML. Выберите MyVpn и режим Rule. Сначала проверьте браузер через системный прокси, затем включите TUN с разрешением ОС для всего устройства. Не включайте два VPN одновременно.
- Для Xray-совместимого приложения импортируйте URL подписки, обновите узлы, выберите MyVpn VLESS Reality на 8443. Нужен актуальный клиент с поддержкой используемой версии Reality. Правила профиля Mihomo в обычной VLESS-ссылке отсутствуют.
- Для Mihomo используется TLS 9443 с проверкой сертификата. Не отключайте проверку. UDP к доменам ISP в Mihomo блокируется. У приложений только с UDP возможны проблемы. При соединении по одному IP без имени доменное правило может не сработать.

## 10. Приёмка перед выдачей другим

1. С ноутбука проверьте сертификат входа при включённой точке. Ожидается успешная проверка имени и цепочки.

```bash
VPN=vpn.example.org
openssl s_client -connect "$VPN:9443" -servername "$VPN" -verify_hostname "$VPN" -verify_return_error </dev/null
```

2. Проверьте IP через доверенный сервис, например https://api.ipify.org, в браузере с включённым VPN. Ожидается исходящий адрес NL. Затем временно добавьте только api.ipify.org в список ISP, сохраните, обновите профиль и откройте новое соединение. Ожидается IP провайдера SOCKS5. Удалите тестовое правило и обновите профиль. Сервис проверки увидит IP подключения.
3. Проверьте реальный целевой сайт, DNS, IPv6 и UDP на телефоне через Wi-Fi и мобильную сеть. Если IPv6 идёт мимо VPN, остановите выдачу до исправления маршрутов. Проверьте рост счётчиков прямого выхода, ISP и подписки. Подключение только по TCP не подтверждает UDP.
4. До появления других пользователей перезапустите агент NL командой `docker compose --env-file node.env -f node.yaml restart agent` из /opt/myvpn/production на NL. Проверьте восстановление обоих маршрутов. В момент перезапуска соединения могут оборваться.
5. Отключите тестовую подписку, дождитесь опроса агентов, откройте новые соединения. Доступ должен прекратиться. Включите обратно. При неработающей панели применение изменений задерживается.
6. Выключите клиент и проверьте, что обычное соединение восстановилось. Можно закрыть SSH и выключить ноутбук. Убедитесь с телефона, что VPN работает самостоятельно.

## Если что-то пошло не так

| Симптом | Что проверить |
|---|---|
| Не выпускается сертификат | DNS A/AAAA, доступность TCP 80, nginx -t, отсутствие CDN-прокси |
| Панель 502 | На RU curl -f http://127.0.0.1:3000/healthz и состояние panel, db |
| Не проходит вход | Точное совпадение callback, URL Forgejo, Client ID и секрета, логин владельца, время timedatectl |
| Узел не появляется | curl к /healthz с этого VPS, уникальный токен, DNS, часы, журналы агента |
| NL не соединяется | С NL проверьте TCP 8443 RU, включение точки, публичный адрес RU и доступность цели Reality с RU |
| Mihomo выдаёт ошибку | Роль «Зарубежный», User-Agent, имя TLS, права группы 65532, порт 9443, актуальность профиля |
| Обычные сайты работают, AI нет | Пароль SOCKS5, список разрешённых IP, баланс провайдера, домены, TCP, DNS ISP |
| Контейнеры перезапускаются | free -h, df -h, docker stats --no-stream, journalctl -k -g 'Out of memory' |

Журналы панели на RU смотрите локально. Не публикуйте полный вывод, секреты и URL подписок. Для агентов используйте команды logs из шага 7.

```bash
cd /opt/myvpn/production
docker compose --env-file panel.env -f panel.yaml logs --tail 50 panel db
```

Чтобы приостановить VPN, отключите точку и дождитесь обновления агентов либо остановите агент RU. Остановка одной панели не отключает уже настроенные маршруты.

```bash
docker compose --env-file node.env -f node.yaml -f entry.yaml stop agent
# Возобновить на RU
docker compose --env-file node.env -f node.yaml -f entry.yaml up -d
```

## Резервная копия и передача владельцу

На RU после запуска и перед обновлениями выполните следующий блок. Проверка списка содержимого не заменяет пробное восстановление в отдельную БД.

```bash
cd /opt/myvpn/production
umask 077
DUMP="/root/myvpn-$(date +%Y%m%d-%H%M%S).dump"
docker compose --env-file panel.env -f panel.yaml exec -T db pg_dump -U myvpn -Fc myvpn > "$DUMP" &&
docker compose --env-file panel.env -f panel.yaml exec -T db pg_restore -l < "$DUMP" >/dev/null &&
echo "OK $DUMP"
```

Передайте владельцу зашифрованную копию дампа, panel.env, двух отдельных node.env, конфигурации Nginx и хука Certbot через защищённое хранилище. Сохраните версию образа. Не запускайте down -v на рабочей БД. Проверьте самостоятельный вход владельца и уберите временные ключи друга. Если доступ к секретам был у посторонних, запланируйте их замену. Ключ шифрования БД нельзя просто перезаписать.

Локальный стенд проверял маршрутизацию, отказ узлов, DNS, SOCKS5 и отзыв подписки. Эта инструкция не подтверждает доступность ваших конкретных VPS, внешнего Forgejo, сертификатов, провайдера и TUN. Это проверяется при запуске.
