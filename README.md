<div align="center">

<a href="https://blindtechnique.github.io/keen-pbr-sb/"><img src="logo2.png" alt="keen-pbr-sb — сайт проекта" width="160"></a>

# keen-pbr-sb

**Маршрутизация по сайтам и устройствам для Keenetic и Netcraze**

[Сайт](https://blindtechnique.github.io/keen-pbr-sb/) · [Установка](#установка) · [Скачать Stable](https://github.com/blindtechnique/keen-pbr-sb/releases/latest) · [Журнал изменений](CHANGELOG.md)

</div>

Выберите, какие сайты открывать через VPN, а какие — напрямую через провайдера. Можно назначить отдельное подключение телевизору или телефону, добавить резервный туннель и проверить маршрут конкретного сайта. Правила работают на роутере.

Панель поддерживает штатные VPN Keenetic, в том числе WireGuard и AmneziaWG. Для прокси можно подключить sing-box, для прямого доступа — nfqws2. Внешние VPN-серверы проект не предоставляет: понадобится ваш профиль или подписка.

<p align="center">
  <a href="https://blindtechnique.github.io/keen-pbr-sb/#p1"><img src="docs/images/dashboard.webp" width="74%" alt="Дашборд: состояние подключений и трафик"></a>
</p>
<p align="center">
  <a href="https://blindtechnique.github.io/keen-pbr-sb/#p4"><img src="docs/images/rules.webp" width="48%" alt="Списки сайтов и правила маршрутизации"></a>
  <a href="https://blindtechnique.github.io/keen-pbr-sb/#p7"><img src="docs/images/nfqws.webp" width="48%" alt="Выбор стратегии nfqws2"></a>
</p>

Нажмите на снимок, чтобы открыть соответствующий раздел галереи. [Все экраны](https://blindtechnique.github.io/keen-pbr-sb/#shots) · [Найдено пробой](https://blindtechnique.github.io/keen-pbr-sb/#probe) · [На телефоне](https://blindtechnique.github.io/keen-pbr-sb/#phone)

## Установка

[Пошаговая инструкция](https://blindtechnique.github.io/keen-pbr-sb/install.html) · [Для уже установленной панели](#обновление-и-удаление)

### Требования

- Entware в `/opt`, вход по SSH от `root` в **Entware**, не в консоль KeeneticOS.
- В компонентах прошивки: «Поддержка открытых пакетов», «Модули ядра подсистемы Netfilter», «Пакет расширений Xtables-addons для Netfilter». Для встроенного VPN добавьте компонент его протокола.
- Для правил по именам сайтов устройства должны использовать DNS роутера.

Выпускаются IPK для `aarch64-3.10`, `mips-3.4` и `mipsel-3.4`. [Как проверить архитектуру](docs/advanced-use.ru.md#проверка-архитектуры).

### Команда установки

1. Установите необходимые зависимости в SSH Entware:

   ```sh
   opkg update &&
   opkg install curl ca-certificates openssl-util
   ```

2. Установите keen-pbr-sb. Выполните **только одну** из команд:

   **Stable** — последняя стабильная версия:

   ```sh
   curl -fsSL https://blindtechnique.github.io/keen-pbr-sb/install.sh | sh
   ```

   **Alpha** — последняя тестовая версия:

   ```sh
   curl -fsSL https://blindtechnique.github.io/keen-pbr-sb/install.sh | sh -s -- --alpha
   ```

3. Выберите способ входа и дождитесь сообщения «Установка завершена». В домашней сети откройте `http://<адрес-роутера>:12121`. Не публикуйте панель в интернете.

[Установка без GitHub Pages и проверка архитектуры](docs/advanced-use.ru.md). Загрузчик проверяет подпись установщика, сам установщик — подпись и контрольную сумму IPK.

### Вход по учётной записи роутера

Если при установке выбран вход через роутер, нажмите **Keenetic** и введите логин и пароль администратора его веб-интерфейса. Панель сама выберет NDW4 или NDW2. Это не пароль `root` Entware. [Посмотреть форму входа](https://blindtechnique.github.io/keen-pbr-sb/#login).

### Внутренний пароль панели

Если входите через Keenetic, команда `keen-pbr web-password set` в SSH Entware добавит отдельный пароль панели. В форме входа выберите «Пароль keen-pbr». Пароли роутера и Entware не изменятся. [Справка CLI](docs/content/docs/cli.ru.md#отдельный-пароль-веб-панели).

Резервный вход через Entware по умолчанию выключен. Проверить состояние обоих дополнительных способов можно командой `keen-pbr web-password status`.

## Быстрый старт

1. В мастере на дашборде добавьте VPN из файла, ссылки или подписки либо выберите настроенное подключение.
2. Отметьте нужные сайты. Для всего устройства по IPv4 используйте [«VPN для устройств»](docs/DEVICE_VPN.ru.md).
3. Введите сайт в карточке «Куда пойдёт этот трафик?» и откройте его на самом устройстве.

### Если используете nfqws2

- **[Настройки](https://blindtechnique.github.io/keen-pbr-sb/#p7)** — выберите файл для активного blob, посмотрите затронутые секции или переключите патч DoT/DoH. В расширенных параметрах можно проверить наличие глобального IPv6-адреса на WAN.
- **[Найдено пробой](docs/tunnel-probe-registry.ru.md)** — сервис сравнивает доступ напрямую и через выход правила. По умолчанию требуется подтверждение Antifilter. Без сверки с реестром временный сбой у провайдера может направить лишний домен в туннель. Отбор IP настраивается отдельно.

## Обновление и удаление

В **Настройки → Обслуживание → Обновление keen-pbr-sb** скачайте резервную копию, выберите **Stable (main)** и подтвердите предложенный выпуск. Смена канала сама по себе ничего не устанавливает. Обновления nfqws2 и sing-box запускаются отдельно.

[Обновление по SSH](docs/advanced-use.ru.md#обновление) · [Удаление](docs/advanced-use.ru.md#удаление) · [Тестовый канал Alpha](https://github.com/blindtechnique/keen-pbr-sb/blob/alpha/README.md#установка-alpha)

## Документация и помощь

- [Возможности панели и частые вопросы](docs/guide.ru.md) · [Установка и диагностика](docs/advanced-use.ru.md)
- [Форматы списков](docs/list-source-formats.md) · [Соединения](docs/CONNECTIONS.ru.md)
- [Стратегии и обновление nfqws2](docs/nfqws-152.ru.md) · [Найдено пробой](docs/tunnel-probe-registry.ru.md)
- [Сообщить об ошибке](https://github.com/blindtechnique/keen-pbr-sb/issues) — укажите модель, версию и первую ошибку без паролей, ключей и личных ссылок.

## Благодарности

Проект основан на [keen-pbr](https://github.com/maksimkurb/keen-pbr), использует [sing-box](https://github.com/SagerNet/sing-box) для прокси и интегрируется с официальным [nfqws2 для Keenetic](https://github.com/nfqws/nfqws2-keenetic). При разработке учитывался опыт [awg-manager](https://github.com/hoaxisr/awg-manager), [HydraRoute](https://github.com/Ground-Zerro/HydraRoute), [MagiTrickle](https://github.com/MagiTrickle/MagiTrickle) и [nfqws-keenetic-web](https://github.com/nfqws/nfqws-keenetic-web).

keen-pbr-sb — независимый проект, не связанный официально с Keenetic, Netcraze и авторами перечисленных программ.

## Лицензия

[GNU General Public License v3.0](LICENSE).
