---
title: Использование CLI keen-pbr
weight: 4
aliases:
  - /docs/advanced/cli/
  - /docs/advanced/signals/
---

`keen-pbr` умеет запускать сервис маршрутизации, проверять его состояние в реальном времени, скачивать данные списков и выводить сгенерированную конфигурацию резолвера.

## Использование

```text
Usage: keen-pbr [options] <command>

Options:
  --config <path>    Путь к JSON файлу конфигурации
  --log-level <lvl>  Уровень логов: error, warn, info, verbose, debug
  --no-api           Отключить REST API во время выполнения
  --version         Показать версию и выйти
  --help            Показать эту справку и выйти

Commands:
  service
  status
  web-password set|status|remove|entware-on|entware-off
  download
  generate-resolver-config <res>
  resolver-config-hash
  test-routing <ip-or-domain>
```

Файл конфигурации обычно `/etc/keen-pbr/config.json` на OpenWrt и Debian, и `/opt/etc/keen-pbr/config.json` на Keenetic / NetCraze.

## Опции

| Флаг | Описание |
|---|---|
| `--config <path>` | Путь к JSON файлу конфигурации. |
| `--log-level <lvl>` | Детализация логов: `error`, `warn`, `info`, `verbose` или `debug`. |
| `--no-api` | Отключить REST API, даже если он включён в конфиге. |
| `--version` | Вывести версию и выйти. |
| `--help` | Вывести справку и выйти. |

## Команды

| Команда | Описание |
|---|---|
| `service` | Запустить сервис маршрутизации на переднем плане. |
| `status` | Показать состояние маршрутизации, таблиц маршрутизации, правил и верификации firewall, затем выйти. |
| `web-password set\|status\|remove\|entware-on\|entware-off` | [Задать, проверить или отключить внутренний пароль панели](#отдельный-пароль-веб-панели). |
| `download` | Загрузить все списки с URL в кэш, затем выйти. |
| `generate-resolver-config <res>` | Вывести сгенерированную конфигурацию резолвера в stdout. Поддерживаемые резолверы: `dnsmasq-ipset`, `dnsmasq-nftset`. |
| `resolver-config-hash` | Вывести MD5-хеш сгенерированного сопоставления домен-ipset, затем выйти. |
| `test-routing <ip-or-domain>` | Сравнить ожидаемую и фактическую маршрутизацию для данного IP или домена. |

## Отдельный пароль веб-панели

Если основной вход настроен через Keenetic, администратор может добавить второй
способ входа. В терминале Entware по SSH от `root`, при работающем сервисе:

```sh
keen-pbr web-password set
```

Дважды введите новый пароль панели (от 12 символов, до 256 байт).
Ввод не отображается. Не передавайте пароль аргументом команды. Обновите
страницу входа, выберите **Пароль keen-pbr** и введите его без имени пользователя.
Для подтверждения важных действий в этом сеансе нужен тот же пароль.
Вход через Keenetic остаётся доступным. Пароли роутера и Entware не меняются.

- `keen-pbr web-password status` — проверить, включён ли дополнительный вход.
- `keen-pbr web-password set` — задать или заменить пароль.
- `keen-pbr web-password remove` — убрать только внутренний пароль.
- `keen-pbr web-password entware-on` — разрешить отдельный вход по паролю `root` Entware (по умолчанию выключен).
- `keen-pbr web-password entware-off` — отключить его, не меняя внутренний пароль.

Вход через Keenetic выбирает NDW4, если роутер его предлагает. Для старых прошивок остаётся NDW2.
Резервный вход Entware проверяется локально по `/opt/etc/shadow` на поддерживаемых системах с SHA-crypt. Пароль не сохраняется в панели и не передаётся роутеру для проверки через KeeneticOS. Не используйте заводской пароль и не вводите пароль root через недоверенную сеть. Если способ недоступен, используйте отдельный пароль панели.

Изменения применяются без перезапуска и закрывают действующие сеансы панели.
Все способы дают права администратора панели и требуют того же защищённого
подключения. По умолчанию дополнительный вход отключён. В `auth.json`
сохраняется только производный ключ с солью. На Keenetic это
`/opt/etc/keen-pbr/auth.json`: пароль сохраняется после перезагрузки.
При отключении авторизации или переходе на основной локальный аккаунт
дополнительный пароль удаляется.

Если забыли внутренний пароль, снова выполните `keen-pbr web-password set`.
Старый пароль не нужен, но необходим доступ `root` к Entware. Если кнопка
не появилась, проверьте `keen-pbr web-password status` и обновите страницу
входа. Справка в терминале: `keen-pbr web-password --help`.

## Сигналы

Когда `keen-pbr` работает как управляемый сервис (демон), им также можно управлять через Unix-сигналы:

| Сигнал | Действие |
|---|---|
| `SIGUSR1` | Повторная проверка таблиц маршрутизации и немедленный запуск urltest-замеров задержки |
| `SIGHUP` | Полная перезагрузка: повторная загрузка списков при изменениях, повторное применение правил firewall и маршрутизации |
| `SIGTERM` / `SIGINT` | Корректное завершение работы |

Пример полной перезагрузки через сигнал SIGHUP:

```bash {filename="bash"}
kill -HUP $(cat /var/run/keen-pbr.pid)
```

## Примеры

Проверить состояние маршрутизации и firewall:

```bash {filename="bash"}
keen-pbr status
```

Пример вывода:

```text
keen-pbr status - config: /etc/keen-pbr/config.json
Firewall backend: nftables

Outbounds:
  corp_vpn [interface] iface=corp_vpn fwmark=0x00010000 table=402
    route   table=402 default dev corp_vpn ............................... OK
    rule    0x00010000/0x00ff0000 -> table=402 pri=402 ........... OK [v4+v6]
  auto_vpn [urltest] fwmark=0x00060000 table=407
    route   table=407 default dev corp_vpn ............................... OK
    rule    0x00060000/0x00ff0000 -> table=407 pri=407 ........... OK [v4+v6]

Firewall:
  chain   KeenPbrTable / prerouting hook ............................... OK
    rule    kpbr4_generic -> MARK 0x00010000 ........................ MISSING
     правило не найдено в цепочке prerouting nftables

Overall: DEGRADED (2 проверки не пройдено)
Статус: OK / MISSING / MISMATCH / ERROR
```

Загрузить все списки с URL:

```bash {filename="bash"}
keen-pbr download
```

Пример вывода:

```text
[google] Not modified (304)
[internal.site] Skipped (no URL)
[generic] Skipped (no URL)
```

Сгенерировать конфигурацию резолвера:

```bash {filename="bash"}
keen-pbr generate-resolver-config dnsmasq-ipset
```

Пример вывода:

```text
# Generated by keen-pbr (dnsmasq-ipset) - do not edit manually

address=/use-application-dns.net/

rebind-domain-ok=keen.pbr
server=/check.keen.pbr/127.0.0.88#53

server=10.100.100.100

# List: google
ipset=/google.com/www.google.com/.../kpbr4d_google,kpbr6d_google
```

Строка canary выше включена по умолчанию. Значение `dns.firefox_doh_canary: false`
убирает её; настройка учитывается в хеше конфигурации резолвера.

Вывести хеш конфигурации резолвера:

```bash {filename="bash"}
keen-pbr resolver-config-hash
```

Пример вывода:

```text
6aa71fa9012013b242460b9d1e173d82
```

Протестировать совпадение ожидаемой и фактической маршрутизации:

```bash {filename="bash"}
keen-pbr test-routing google.com
```

Пример вывода:

```text
Target: google.com
Resolved IPs: 2001:4860:4860::8888, 142.250.74.14

IP                        | List Match               | Expected Outbound  | Actual Outbound    | Status
---------------------------------------------------------------------------------------------------
2001:4860:4860::8888      | google (via google.com)  | corp_vpn           | corp_vpn           | OK
142.250.74.14             | google (via google.com)  | corp_vpn           | corp_vpn           | OK
```
