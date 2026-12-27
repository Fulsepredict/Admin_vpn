# 🛡️ Admin_vpn (Enterprise Edition)

[![CI](https://github.com/Fulsepredict/Admin_vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/Fulsepredict/Admin_vpn/actions/workflows/ci.yml)

> Установщик и консольная панель управления VPN на базе **Hysteria 2** с анти-ТСПУ обфускацией **Salamander** (`:25443`), **Google BBR**, трёхконтурной маршрутизацией (**Direct** + **Cloudflare WARP IPv4-Only `WireGuard`** + резидентский US SOCKS5 **`google_us` / `SX.ORG`**), **Smart ACL + Sniffing (`5228-5230`)** и безопасным транзакционным движком.

---

## ⚡ Ключевые возможности

* 🦎 **Анти-ТСПУ шифрование `Salamander` и статический порт `25443` из коробки:** шифрует UDP-пакеты с первого байта (`obfs=salamander&obfs-password=...`), скрывая заголовки QUIC и `SNI` от сигнатурного и поведенческого анализа ТСПУ. Статическая ссылка на порт `25443` (перенаправляемый в `:443` правилом `iptables PREROUTING --dst-type LOCAL`) обходит блок `UDP 443` без багованных `mport`-прыжков в `NekoBox`.
* 🇺🇸 **Трёхконтурная маршрутизация и резидентский прокси `google_us` (`SX.ORG`):**
  1. **Экосистема Google (55 доменов — Account, Payments, Play, Gemini, Antigravity IDE, Gmail, YouTube):** через бесплатный `WARP IPv4-only` либо выделенный домашний US Sticky SOCKS5 (`vpn-admin google-proxy set`, живой pre-check геолокации и Google ESF через `curl -K -` без утечки паролей в `ps aux` и логи, права `0640 root:hysteria`).
  2. **Остальные ИИ, Discord и соцсети (ChatGPT, Claude, Discord + голос, Instagram, Netflix, Spotify):** через бесплатный ядровой **`WireGuard WARP IPv4-only`** (`0` байт расхода резидентского прокси).
  3. **Обычный веб, GitHub, Steam и `.ru`:** напрямую через IPv4 VPS на скорости **Google BBR** (`0` байт расхода прокси).
* 🛡️ **100% WARP IPv4-Only без утечки в `2a09:bac5:...`:** интерфейс `wg-quick@warp` (`Table = 51820`, `MTU = 1280`, `TCPMSS = 1240`, `bindDevice: warp`) + резерв `socks5-ipv4` (`warp-ipv4-guard`) для LXC/OpenVZ.
* 🚀 **Стабильность длинных ИИ-стримов:** `ignoreClientBandwidth: true`, `maxIdleTimeout: 120s`, `udpIdleTimeout: 120s`, `disablePathMTUDiscovery: true`, буферы ядра **16 MB**, `tcp_mtu_probing = 1` и `tcp_keepalive_time = 25s`.
* 🔒 **Атомарность, Pre-flight и защита SSH:** пакетное управление доменами (`vpn-admin add-domain`), pre-flight проверка `hysteria server` на `127.0.0.1:0` внутри `/etc/hysteria`, атомарный `rename(2)`, раздельные `flock` и отвязанный рестарт `systemd-run --collect` с автооткатом.
* 🧱 **Защита периметра, DoT и X509v3 SAN:** зашифрованный `tls://1.1.1.1:853`, блокировка SSRF/LAN-подсетей в `acl.inline` и сертификаты с `X509v3 Subject Alternative Name` (`pinSHA256` + `SNIGuard`).

---

## 🚀 Установка на новый сервер

Поддерживаются **Ubuntu 22.04 / 24.04** и **Debian 12** (`root`):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/setup.sh)
```

Повторный запуск идемпотентен: **пароль VPN, ключ `Salamander`, сертификат, контур `google_us` (`SX.ORG`), режим `google-mode` и пользовательские домены сохраняются**.

---

## ♻️ Обновление работающего сервера и привязка резидентского прокси Google

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/install.sh)
vpn-admin upgrade -y
vpn-admin obfs on
vpn-admin google-proxy set          # интерактивная привязка SX.ORG SOCKS5 для 55 доменов Google
vpn-admin check-warp
```

Команда `vpn-admin upgrade -y` полностью сохраняет активный `obfs: salamander` и контур `google_us` без дублирования правил.

---

## 💻 Эталонная настройка клиента Windows 11 (`NekoBox 4.0.1` / `Throne`)

`vpn-admin link` выводит **6 готовых ссылок** (с автоматической подстановкой `obfs=salamander&obfs-password=…` и `pinSHA256=…`):

| № | Ссылка | Когда использовать |
|---|--------|--------------------|
| **1** | `hy2://…:25443?…&obfs=salamander&obfs-password=…&sni=bing.com&pinSHA256=…#Hysteria2-Static-25443` | **Главная рекомендация в РФ.** Статический порт `25443` **без `mport`** + `Salamander`: обходит блок `UDP 443` на ТСПУ и исключает 60-секундные зависания `Hop Port` |
| 2 | `hy2://…:25443?…&mport=20000-50000#Hysteria2-AntiTSPU-Hop` | Hop-Only в `20000-50000` без `443` (для клиентов `sing-box 1.12+` / `Throne`) |
| 3 | `hy2://…:443?…#Hysteria2` | Статический порт `443` (для сетей без блокировки `UDP 443`) |
| 4 | `hy2://…:443?…&mport=443,20000-50000#Hysteria2-PortHop` | Смешанный Port Hopping (`443` + `20000-50000`) |
| 5 | `hy2://…:25443?…#Hysteria2-Static-25443-NoPin` | Порт `25443` без `pinSHA256` (для старых клиентов) |
| 6 | `hysteria2://…@IP:443,20000-50000/?…#Hysteria2-Official` | Официальный формат URI Hysteria 2 |

### Пошаговая проверка 3 окон `NekoBox` на Windows 11:
1. **Окно 1 (`Настройки → Настройки Tun`):**
   * `Stack`: **`Mixed`** (совместимость с Electron / **Discord**) | `MTU`: **`1280`** (выравнивание `MSS = 1240` с `WARP`).
   * Галочки: `Strict Route` ✅, `Встроен. Tun*` ✅ | Сняты: `Вкл. IPv6 в Tun` ⬜, `FakeDNS` ⬜, `Режим белого списка*` ⬜.
   * `Пропускать CIDR`: `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`.
   * `Пропускать процессы`: только `ssh.exe`, `scp.exe`, `sftp.exe` (**никогда не добавляйте `svchost.exe`**, иначе системный DNS утечёт мимо VPN!).
2. **Окно 2 (`Настройки → Маршруты`):**
   * Вкладка **`Общие`**: `Режим подслушивания`: `Подслушивать для маршрутизации` | **`Стратегия доменов*`: ПУСТО** *(убирает повторный блокирующий DNS-опрос на каждое TCP-соединение)* | `Стратегия выбора адреса сервера`: **ПУСТО**.
   * Вкладка **`DNS`**: `Удаленный (remote) DNS`: **`udp://1.1.1.1`** (`Стратегия запросов`: **`ipv4_only`**) | `DNS для "прямых" запросов*`: **`udp://1.1.1.1`** (`Стратегия запросов`: **`ipv4_only`**) | Галочка **`Вкл. DNS-маршрутизацию`: СНЯТА ⬜** | `Final DNS Out`: **`proxy`**.
3. **Окно 3 (`Карточка профиля Hysteria2`):**
   * `Порт`: **`25443`** | **`Hop Port`: ПУСТО** (`Hop Interval`: **пусто**) | `Скорость отдачи / приема`: **`0` / `0`**.
   * `Пароль для обфускации`: ключ `Salamander` из `vpn-admin link` | `SNI`: `bing.com`.
   * После сохранения настроек **выключите галочку `Режим TUN` на 3 секунды и включите обратно** (в `Журнале` пойдут датаграммы `1.1.1.1:53` вместо TCP `:443`).
* Инструкция обхода для банков и сервисов РФ: `vpn-admin ru-bypass`.

---

## 🖥️ Команды панели `vpn-admin`

```bash
vpn-admin                                   # интерактивное TUI-меню
vpn-admin status                            # статус Hysteria, Salamander, google_us, WARP, BBR
vpn-admin link                              # 6 ссылок подключения (25443 + Salamander + pinSHA256)
vpn-admin google-proxy [set|status|off]     # резидентский SOCKS5 (SX.ORG) для 55 доменов Google
vpn-admin obfs [on|rotate|off|status]       # анти-ТСПУ обфускация Salamander
vpn-admin google-mode [direct|warp|proxy]   # переключение маршрута Google (direct ↔ warp ↔ proxy)
vpn-admin warp-mode [wg-ipv4|socks5-ipv4]   # переключение бэкенда WARP IPv4-only
vpn-admin check-warp                        # сверка Direct vs WARP, Salamander, MTU, TCPMSS, SAN
vpn-admin add-domain d1.com d2.com,d3.com   # пакетное добавление доменов за 1 рестарт
vpn-admin remove-domain d1.com d2.com       # пакетное удаление доменов за 1 рестарт
vpn-admin domains                           # список доменов через WARP
vpn-admin test-ai                           # проверка ChatGPT / Claude / YouTube / Antigravity
vpn-admin ru-bypass                         # правила обхода для банков РФ, LAN и ssh.exe
vpn-admin password [НОВЫЙ]                  # сменить пароль VPN (8–64 символа: A-Z a-z 0-9 _ -)
vpn-admin upgrade [-y]                      # атомарное обновление конфига (сохраняет Salamander/google_us)
vpn-admin restart | toggle | logs | backup  # управление службами, журналом и бэкапами
vpn-admin update | self-update | info       # обновление Hysteria 2, самой панели и инфо об ОС
```

---

## 📂 Модульная структура проекта (`<= 350` строк на файл)

```text
Admin_vpn/
├── setup.sh                      # установщик сервера (Ubuntu/Debian, Salamander из коробки)
├── vpn-admin.sh                  # точка входа CLI / TUI панели
├── install.sh                    # staging-установщик и обновлятор панели + lib/
├── lgraph.yaml                   # архитектурные правила (max_file_lines: 350, no_cycles)
├── lib/
│   ├── constants.sh              # единые константы, пути и списки доменов Google/WARP
│   ├── validation.sh             # валидация, URI-кодирование, ссылки и чтение TTY
│   ├── config.sh                 # атомарная запись, сертификат X509v3 SAN, QUIC, DoT, Sniff
│   ├── acl.sh                    # Smart ACL, SSRF-защита, режимы direct/warp/proxy, upgrade
│   ├── transaction.sh            # flock, pre-flight на 127.0.0.1:0, права 0640, systemd-run
│   ├── obfs.sh                   # анти-ТСПУ обфускация Salamander (генерация и CLI obfs)
│   ├── google_proxy.sh           # резидентский SOCKS5 google_us (curl -K - pre-check)
│   ├── warp.sh                   # WireGuard WARP IPv4-only (wgcf v2.3.0 uTLS) и socks5-ipv4
│   ├── healthcheck.sh            # cron-мониторинг, check-warp и тест обхода антифрода
│   ├── ui_commands.sh            # команды статуса, ссылок, служб и NAT-миграции
│   ├── ui_domains.sh             # команды доменов, google-proxy, google-mode и warp-mode
│   ├── lifecycle.sh              # установка панели, живой upgrade и self-update
│   └── warp_ipv4_guard.py        # Python asyncio SOCKS5 IPv4-only шлюз (резерв LXC/OpenVZ)
├── tests/
│   ├── test_audit.py             # точка входа юнит-тестов
│   ├── test_helpers.py           # изолированное окружение TempConfig и запуск Git Bash
│   ├── yaml_compat.py            # адаптер PyYAML + строгий оффлайн YAML-парсер
│   ├── test_config_acl.py        # тесты конфигов, батчинга доменов, SSRF и upgrade
│   ├── test_ops_security.py      # тесты LF, <=350 строк, SAN, staging и транзакций
│   ├── test_salamander_proxy.py  # тесты Salamander, google_us и живого SOCKS5 pre-check
│   ├── test_warp_guard.py        # e2e-тесты асинхронного SOCKS5 шлюза warp_ipv4_guard
│   ├── integration.sh            # интеграционные тесты на Ubuntu 24.04
│   └── integration_tunnel.sh     # сквозной тест туннеля (:25443 + Salamander + netns)
└── .github/workflows/ci.yml      # CI пайплайн (ShellCheck + Unit + Integration)
```
