# cii

[English](README.md)

[![release](https://img.shields.io/github/v/release/arngory/cii)](https://github.com/arngory/cii/releases/latest)
[![ci](https://github.com/arngory/cii/actions/workflows/ci.yml/badge.svg)](https://github.com/arngory/cii/actions/workflows/ci.yml)
[![license](https://img.shields.io/github/license/arngory/cii)](LICENSE)

**cii — complete information about current IP.** Сайты судят о вас по IP-адресу: по нему выбирают страну, показывают капчу или не открываются вовсе. cii показывает, что они видят и почему что-то не работает. Это один статический бинарник для Linux, macOS и Windows.

- **Новый VPS:** чистый ли адрес, какую страну видят сервисы, насколько быстры диск, процессор и сеть
- **VPN или прокси:** как на самом деле выглядит выход, не утекает ли DNS, какие стриминги и ИИ-сервисы открываются
- **Не открывается сайт:** подмена DNS, DPI, геоблокировка или плохой адрес
- **Медленная связь:** какими путями идёт трафик, какой MTU пропускает путь, проходят ли QUIC и UDP

<picture>
  <source media="(max-width: 700px)" srcset="docs/img/demo-ru-narrow.svg">
  <img src="docs/img/demo-ru.svg" alt="Пример отчёта cii на выдуманных данных" width="1074">
</picture>

## Запуск

Linux и macOS:

```bash
curl -fsSLo cii "https://github.com/arngory/cii/releases/latest/download/cii-$(uname -s | tr A-Z a-z)-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/;s/armv7l/arm-7/;s/i[3-6]86/386/')" && chmod +x cii && ./cii
```

Windows (PowerShell):

```powershell
iwr https://github.com/arngory/cii/releases/latest/download/cii-windows-amd64.exe -OutFile cii.exe; .\cii.exe
```

Без параметров cii показывает меню режимов; номер или флаги можно дописать сразу: `./cii 2m`. Homebrew, Scoop, Docker, пакеты и проверка подписи — в [docs/INSTALL.md](docs/INSTALL.ru.md).

## Что проверяет

| Раздел | Что внутри | Подробнее |
|---|---|---|
| Качество IP | тип адреса, оценки риска, прокси, VPN, Tor, хостинг, чёрные списки, почта | [RISK_CHECKS](docs/RISK_CHECKS.ru.md) |
| Регион | страна по GeoIP-базам и по мнению платформ, CDN-узлы | [REGION_CHECKS](docs/REGION_CHECKS.ru.md) |
| Сервисы | стриминг, AI, сайты; региональные каталоги | [SERVICE_CHECKS](docs/SERVICE_CHECKS.ru.md) |
| Цензура | DNS, перехват 53-го порта, DPI, геоблокировки, Telegram, captive-портал | [CENSOR_CHECKS](docs/CENSOR_CHECKS.ru.md) |
| Маршруты | пути к крупным сетям: напрямую, транзит, крюк | [ROUTE](docs/ROUTE.ru.md) |
| Бенчмарк | система, диск, CPU, скорость, iperf3 | [BENCH](docs/BENCH.ru.md) |

cii обращается только к адресам, которые объявил заранее (`cii --plan` печатает их все), ничего никуда не отправляет и не пользуется чужими ключами: [сетевая политика](docs/NETWORK_POLICY.ru.md).

## Документация

- [Использование](docs/USAGE.ru.md) — меню, команды, флаги, лог, `--mask`
- [Установка](docs/INSTALL.ru.md) и [конфигурация](docs/CONFIG.ru.md)
- [Офлайн-базы и лицензии данных](docs/DATA_SOURCES.ru.md)
- Разработчикам: [архитектура](docs/ARCHITECTURE.ru.md), [сборка и релизы](docs/DEVELOPMENT.ru.md), [план](docs/ROADMAP.ru.md), [благодарности](CREDITS.ru.md)

## Лицензия

[AGPL-3.0](LICENSE). Данные DB-IP — CC BY 4.0, IPinfo Lite — CC BY-SA 4.0.
