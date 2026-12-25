# 🛡️ Admin_vpn (Enterprise Edition)

[![CI](https://github.com/Fulsepredict/Admin_vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/Fulsepredict/Admin_vpn/actions/workflows/ci.yml)

> Установщик и консольная панель управления VPN на базе **Hysteria 2** с **Google BBR**, **Cloudflare WARP IPv4-Only (`WireGuard` + `TCPMSS 1240`)**, **Smart ACL + Sniffing (`5228-5230`)**, защитой длинных ИИ-стримов (`QUIC 120s` + `TCP KeepAlive 25s`) и безопасным транзакционным движком.

---

## ⚡ Ключевые возможности

* 🛡️ **100% WARP IPv4-Only без утечки в `2a09:bac5:...`:** ядровой интерфейс `WireGuard` (`wg-quick@warp`, изолированная таблица `Table = 51820`, `MTU = 1280`, `TCPMSS = 1240`) + нативный `Hysteria 2` outbound (`mode: 4`, `bindDevice: warp`). Основная таблица маршрутов сервера (`main`) и SSH не затрагиваются, трафик WARP управляется ядровым **Google BBR**, а для LXC/OpenVZ предусмотрен автоматический резерв `socks5-ipv4` (`warp-ipv4-guard`).
* 🇺🇸 **Полный единый контур экосистемы Google (55 доменов):** `google.com` (`payments`, `play`, `one`), **YouTube** (`youtube.com`, `youtu.be`, `googlevideo.com`, `ytimg.com`), **Gmail** (`gmail.com`, `googlemail.com`), **Antigravity IDE & Gemini** (`antigravity.google`, `googleapis.com`, `deepmind.google`) и антифрод-телеметрия (`doubleclick.net`, `googlesyndication.com`), плюс сниффинг портов **`5228-5230/tcp`** (`mtalk.google.com`). Никаких фоновых утечек кук Google с прямого IP VPS.
* 🚀 **Стабильность длинных (10+ мин) сессий ИИ-агентов и 5G/LTE:** `ignoreClientBandwidth: true` (принудительный BBR вместо Brutal), `maxIdleTimeout: 120s`, `udpIdleTimeout: 120s`, `disablePathMTUDiscovery: true`, буферы ядра **16 MB**, `tcp_mtu_probing = 1` и короткий `tcp_keepalive_time = 25s` (удерживает SSE/HTTP2-стримы во время фаз *Extended Thinking*).
* 🔒 **Атомарность, Pre-flight и защита SSH:** пакетное добавление/удаление доменов (`vpn-admin add-domain d1 d2 d3`) за **1** рестарт, pre-flight проверка конфига самим движком `hysteria server` на `127.0.0.1:0` внутри `/etc/hysteria`, атомарный `rename(2)`, раздельные `flock` и отвязанный через `systemd-run --collect` перезапуск с автооткатом (терминал SSH не зависает даже при обрыве туннеля).
* 🧱 **Защита периметра, DoT и X509v3 SAN:** зашифрованный DNS `tls://1.1.1.1:853`, блокировка SSRF/LAN-пакетов (`0.0.0.0/8`, `127.0.0.0/8`, RFC1918, CGNAT, IPv6 local) в `acl.inline`, сертификаты с расширением `X509v3 Subject Alternative Name` (`pinSHA256` + `SNIGuard`) и Port Hopping NAT строго с `! -i lo -m addrtype --dst-type LOCAL`.

---

## 🚀 Установка на новый сервер

Поддерживаются **Ubuntu 22.04 / 24.04** и **Debian 12** (`root`):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/setup.sh)
```

Повторный запуск идемпотентен: **пароль, сертификат, режим `google-mode` и пользовательские домены сохраняются**.

---

## ♻️ Обновление работающего сервера

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/install.sh)
vpn-admin upgrade -y
vpn-admin warp-mode wg-ipv4
vpn-admin check-warp
```

Если родной IPv4 вашего американского VPS имеет идеальную репутацию в Google (без метки РФ), экосистему Google можно переключить на прямой IPv4 сервера (`mode: 4`): `vpn-admin google-mode direct`.

---

## 💻 Рекомендуемый профиль клиента Windows 11 (`NekoBox` / `Throne`)

`vpn-admin link` выводит 5 ссылок:

| № | Ссылка | Когда использовать |
|---|--------|--------------------|
| 1 | `hy2://…:25443?…&sni=bing.com&pinSHA256=…&mport=20000-50000#Hysteria2-AntiTSPU` | **Рекомендуемая в РФ при блоке `UDP 443` на ТСПУ.** Мгновенный старт через `25443` и прыжки только в `20000-50000` (`Hop Interval = 60s`) |
| 2 | `hy2://…:443?…&sni=bing.com&pinSHA256=…#Hysteria2` | Статический порт `443` (если провайдер не глушит одиночный `UDP 443`) |
| 3 | `hy2://…&sni=bing.com&pinSHA256=…&mport=443,20000-50000#Hysteria2-PortHop` | Смешанный Port Hopping (`443` + `20000-50000`) |
| 4 | `hy2://…&sni=bing.com&mport=…#Hysteria2-PortHop-NoPin` | Для старых клиентов без поддержки `pinSHA256` |
| 5 | `hysteria2://…@IP:443,20000-50000/?…&sni=bing.com…` | Официальный формат URI Hysteria 2 |

**Оптимальные настройки `TUN` в `NekoBox` на Windows 11:**
* `Stack`: **`Mixed`** (полная совместимость с Electron / **Discord**; домены Discord уже включены в пресет WARP) | `MTU`: **`1280`** (выравнивание `MSS = 1240` с `WARP`) | `Strict Route`: **`Включён`** | `FakeDNS`: **`Выключен`**.
* `Порт`: **`25443`** | `Hop Port`: **`20000-50000`** (без мёртвого `443,`) | `Hop Interval (s)`: **`60`** | `Up / Down Mbps`: **`0` / `0`** | `Domain Strategy`: **`prefer_ipv4`**.
* **Маршрутизация (`direct`):** процессы `ssh.exe`, `scp.exe`, `sftp.exe` (выводит управление VPS по SSH из-под туннеля) и частные подсети `ip_is_private: true` + `route_exclude_address` RFC1918. **Никогда не добавляйте `svchost.exe` в исключения**, чтобы не пустить системный DNS Windows (`Dnscache`) мимо VPN.
* Инструкция раздельного туннелирования для банков и сервисов РФ: `vpn-admin ru-bypass`.

---

## 🖥️ Команды панели `vpn-admin`

```bash
vpn-admin                                   # интерактивное TUI-меню
vpn-admin status                            # статус Hysteria, WARP IPv4-only, sniffing, BBR
vpn-admin check-warp                        # сверка Direct vs WARP (стек IPv4/IPv6, MTU, TCPMSS, SAN)
vpn-admin warp-mode [wg-ipv4|socks5-ipv4]   # переключить бэкенд WARP IPv4-only
vpn-admin google-mode [direct|warp]         # маршрут всей экосистемы Google/YouTube/Gmail/Antigravity
vpn-admin add-domain d1.com d2.com,d3.com   # пакетное добавление доменов за 1 рестарт
vpn-admin remove-domain d1.com d2.com       # пакетное удаление доменов за 1 рестарт
vpn-admin domains                           # список доменов через WARP
vpn-admin link                              # ссылки подключения с sni=bing.com и pinSHA256
vpn-admin test-ai                           # проверка ChatGPT / Claude / YouTube / Antigravity
vpn-admin ru-bypass                         # правила обхода для банков РФ, LAN и ssh.exe
vpn-admin password [НОВЫЙ]                  # сменить пароль (8–64 символа: A-Z a-z 0-9 _ -)
vpn-admin upgrade [-y]                      # атомарное обновление конфига и NAT-правил
vpn-admin restart | toggle | logs | backup  # управление службами, журналом и бэкапами
vpn-admin update | self-update | info       # обновление Hysteria 2, самой панели и инфо об ОС
```

---

## 📂 Модульная структура проекта (`<= 350` строк на файл)

```text
Admin_vpn/
├── setup.sh                      # установщик сервера (Ubuntu/Debian)
├── vpn-admin.sh                  # точка входа CLI / TUI панели
├── install.sh                    # staging-установщик и обновлятор панели + lib/
├── lgraph.yaml                   # архитектурные правила (max_file_lines: 350, no_cycles)
├── lib/
│   ├── constants.sh              # единые константы, пути и списки доменов Google/WARP
│   ├── validation.sh             # валидация, нормализация батчей и чтение TTY
│   ├── config.sh                 # атомарная запись, сертификат X509v3 SAN, QUIC, DoT, Sniff
│   ├── acl.sh                    # Smart ACL, SSRF-защита, батчинг доменов, render/upgrade
│   ├── transaction.sh            # flock, pre-flight на 127.0.0.1:0, systemd-run воркер
│   ├── warp.sh                   # WireGuard WARP IPv4-only (wgcf v2.3.0 uTLS) и socks5-ipv4
│   ├── healthcheck.sh            # бережный cron-мониторинг и диагностика check-warp
│   ├── ui_commands.sh            # команды статуса, ссылок, служб и NAT-миграции
│   ├── ui_domains.sh             # команды доменов, режимов Google/WARP и диагностики
│   ├── lifecycle.sh              # установка панели, живой upgrade и self-update
│   └── warp_ipv4_guard.py        # Python asyncio SOCKS5 IPv4-only шлюз (резерв LXC/OpenVZ)
├── tests/
│   ├── test_audit.py             # точка входа юнит-тестов
│   ├── test_helpers.py           # изолированное окружение TempConfig и запуск Git Bash
│   ├── yaml_compat.py            # адаптер PyYAML + строгий оффлайн YAML-парсер
│   ├── test_config_acl.py        # тесты конфигов, батчинга доменов, SSRF и upgrade
│   ├── test_ops_security.py      # тесты LF, <=350 строк, SAN, staging и транзакций
│   ├── test_warp_guard.py        # e2e-тесты асинхронного SOCKS5 шлюза warp_ipv4_guard
│   ├── integration.sh            # интеграционные тесты на Ubuntu 24.04
│   └── integration_tunnel.sh     # сквозной тест туннеля в отдельном network namespace
└── .github/workflows/ci.yml      # CI пайплайн (ShellCheck + Unit + Integration)
```
