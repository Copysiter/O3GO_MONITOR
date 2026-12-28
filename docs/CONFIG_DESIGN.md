# Настройки YAML простым языком

Рабочий файл — [config/services.yml](../config/services.yml). Он уже содержит все три приложения и два сервера. Обычно нужно заменить только адреса, имя SSH-пользователя, имя Compose-проекта и пути логов. Пароли хранятся в `.env`.

## Как читать структуру

```text
monitor       как часто проверять и сколько ждать ответа
telegram      вход в бота и администраторы
storage       где SQLite и сколько хранить историю
defaults      общие настройки для всех серверов и приложений
hosts         серверы и подключения SSH
services      приложения, их проверки, контейнеры и логи
```

Отступы обозначают вложенность. Используйте пробелы, не табуляцию. Один и тот же ключ нельзя указывать дважды. В `.yml` можно оставить комментарий после `#`.

## Сервер — это машина, к которой подключаемся по SSH

```yaml
hosts:
  stat:
    title: stats_cloud
    ssh:
      host: 203.0.113.10
      port: 22
      user: root
      auth_method: password
      password_env: STAT_SSH_PASSWORD
      known_hosts_file: /run/secrets/known_hosts
      python_path: /usr/bin/python3
      use_sudo: false
```

| Поле | Значение |
|---|---|
| `stat` | Короткое внутреннее имя сервера. На него ссылаются приложения |
| `title` | Понятное имя для отчёта |
| `host` | Реальный IP или домен сервера; указанный выше IP демонстрационный |
| `port` | Порт SSH, обычно 22 |
| `user` | Существующий пользователь сервера |
| `auth_method` | Всегда `password` |
| `password_env` | Имя переменной с паролем в `.env`, не сам пароль |
| `known_hosts_file` | Путь внутри контейнера бота к проверенным публичным ключам серверов |
| `python_path` | Путь к Python 3.9+ на сервере; по умолчанию `/usr/bin/python3` |
| `use_sudo` | Добавлять ли `sudo -n` перед Python; для `root` оставьте `false` |

Для `campaigner` заполните такой же блок второго сервера, с `CAMPAIGNER_SSH_PASSWORD`. `o3go` и `o3go_wa` оба ссылаются на `host: stat`, поэтому метрики общей машины собираются один раз за цикл. Значения `title` (`stats_cloud`, `camp_cloud`) и имена сервисов (`o3go_stat`, `o3go_wa`, `o3go_camp`) — отображаемые имена; ключи `stat`, `campaigner`, `o3go`, `o3go_wa`, `o3go_campaigner` остаются внутренними идентификаторами и используются в истории и callback-командах.

Команды находятся у бота и выполняются по SSH из памяти. Никаких скриптов или `policy.json` предварительно устанавливать на сервер не нужно. Пользователь SSH должен иметь доступ к Docker и логам. `use_sudo: true` применяется только если ему уже разрешён запуск Python через `sudo -n` без пароля. Общие `python_path` и `use_sudo` можно задать в `defaults.ssh`.

## Приложение — что проверять на выбранном сервере

```yaml
services:
  o3go:
    title: o3go_stat
    host: stat
    base_url: https://ваш-домен.ru
    checks:
      - id: api
        path: /health/ready
        expected_service: o3go
        expected_checks: {postgres: ok, redis: ok}
```

Бот соединяет `base_url` и `path`: получается `https://ваш-домен.ru/health/ready`. Если `base_url` содержит префикс `/app`, он сохраняется. Поля `expected_service` и `expected_checks` описывают правильный ответ именно вашего endpoint; существующие значения в реестре взяты из проектов.

Можно задать полный адрес отдельной проверки:

```yaml
      - id: api
        url: https://другой-домен.ru/health/ready
        expected_service: o3go
        expected_checks: {postgres: ok, redis: ok}
```

У одной проверки должно быть **либо `path`, либо `url`**. Если у всех проверок полный `url`, `base_url` не нужен. `enabled: false` выключает проверку; `required: false` оставляет её в отчёте, но не делает её обязательной для общего статуса. Нужна хотя бы одна включённая обязательная проверка.

Проверка `api` использует `/health/ready` (зависимости PostgreSQL/Redis). Отдельной проверки `live` больше нет: она не проверяет зависимости и дублирует доступность API. Проверка `web` использует отдельный web-vhost: `https://stat.o3go.ru/health/nginx` для `o3go_stat`, `https://wastat.o3go.ru/health/nginx` для `o3go_wa`, `https://camp2.o3go.ru/health/web` для `o3go_camp`. Для Campaigner старый `camp.o3go.ru` и статический `html` не проверяются; используется новый Next.js из папки `web`. API-хосты (`apistat.o3go.ru`, `apistat2.o3go.ru`, `campaigner.o3go.ru`) на `/health/nginx` отвечают 404.

## Контейнеры Docker Compose

```yaml
    compose:
      directory: /opt/o3go_stat
      files: [docker-compose.yml]
      project_name: o3go_stat
      required_services: [db, redis, api, worker-webhook, worker-analytics, web]
      optional_services: [flower]
```

`project_name` — реальное имя проекта из `docker compose ls` на сервере. Именно по этому имени в Docker labels находятся контейнеры. `required_services` — обязательные компоненты из раздела `services` вашего Compose; отсутствие любого из них считается проблемой. `optional_services` — необязательные компоненты: выключенный Flower не создаёт аварию. Для нескольких одинаковых экземпляров можно указать `expected_replicas: {api: 2}`.

`directory`, `files` и `profiles` описывают размещение Compose-проекта в реестре. Бот выполняет команды Docker по SSH и управляет только найденным точным ID контейнера. Он не запускает Compose из этой папки и не создаёт контейнеры.

`diagnostics.local_api_url` и `diagnostics.local_web_url`, например `http://127.0.0.1:8000/health/ready` и `http://127.0.0.1:8888/health/nginx`, проверяются **с сервера по SSH** каждый цикл, даже когда сервис в норме. Бот показывает локальный замер рядом с внешним для всех проверок `api` и `web`, чтобы отличать сетевую задержку от нагрузки сервиса. Внешний HTTPS-адрес может быть недоступен из-за прокси, хотя локально сервис исправен; это помогает выбрать действие.

## CPU, память и свободное место

```yaml
defaults:
  host_metrics:
    enabled: true
    thresholds:
      cpu_warn_pct: 85
      cpu_critical_pct: 95
      ram_warn_pct: 85
      ram_critical_pct: 95
      disk_free_warn_pct: 15
      disk_free_critical_pct: 5
      disk_free_warn_gb: 5
      disk_free_critical_gb: 1
```

CPU и RAM — процент **занятого** ресурса: больше порога означает проблему. Диски — процент или GB **свободного** места: меньше порога означает проблему. Используются десятичные единицы: 1 GB = 1000 MB. Прежние имена `disk_free_warn_gib` и `disk_free_critical_gib` пока принимаются как псевдонимы, но их значения теперь тоже считаются в GB. Если сработал любой из двух дисковых порогов, придёт предупреждение. CPU/RAM/load подтверждаются двумя циклами; низкое свободное место — сразу. Восстановление ресурса подтверждается двумя нормальными циклами.

`disk_paths` нет. Бот сам получает одну сводку по серверу: всего, занято и свободно. Постоянные локальные файловые системы учитываются без повторного подсчёта bind mounts, tmpfs и Docker overlay. Несмонтированные диски не считаются свободным местом для приложений. Процентные пороги дополнительно проверяются для каждой найденной файловой системы; при её заполнении сообщение называет устройство, а не требует настраивать папки.

CPU — замер за одну секунду, RAM учитывает `MemAvailable`, а не только полностью пустую память. Load 1/5/15 — средняя очередь работы за 1/5/15 минут; для порогов load делится на число CPU.

## Перезапуски

```yaml
    recovery:
      mode: observe
      automatic_restart_services: [api, web]
      manual_restart_services: [api, web]
      manual_start_services: [api, web]
```

`observe` означает наблюдение и уведомления. `safe_restart` разрешает автоматические перезапуски только компонентов из `automatic_restart_services` при подтверждённом Docker `unhealthy` и выполнении остальных условий. Список сам по себе не включает автоматические действия, пока режим `observe`.

`manual_restart_services` и `manual_start_services` определяют кнопки администратора в боте. Все ручные действия требуют отдельного подтверждения. `cooldown_seconds: 1800` задаёт паузу в полчаса; `max_actions_per_6h: 2` — максимум два действия на компонент за шесть часов. Эти ограничения сохраняются после перезапуска бота.

Для отдельного приложения значения переопределяют `defaults.recovery`. Автоматический restart БД, Redis, Beat и workers запрещён валидатором. Чтобы вручную перезапускать worker, добавьте его в ручной список и задайте `stop_timeout_seconds` не меньше 300.

## Логи

```yaml
    logs:
      directory: /opt/o3go_stat/log
      source_timezone: UTC
      legacy_timestamps: true
      components:
        api: app.log
        worker-webhook: worker-webhook.log
```

Это каталог логов **на сервере**. Логи читаются только по кнопке «Проверка логов», не в плановом цикле. `components` связывает компонент и имя его активного файла. Берутся только имена без суффикса даты (`app.log`, `worker-webhook.log`, …), целиком; архивы и `.gz` не читаются. К проверке свободного места этот путь отношения не имеет.

Читатель распознаёт JSONL и старые текстовые строки с многострочным traceback. `source_timezone` нужен для старых дат без корректного часового пояса. Существующие корректные UTC-метки `Z` переводятся автоматически. По умолчанию учитываются уровни `WARNING`, `ERROR`, `CRITICAL`, `FATAL` (`logs.levels`); `logger.exception()` — это `ERROR` с traceback, отдельного уровня `EXCEPTION` нет.

`scan_timeout_seconds` ограничивает время SSH-запроса проверки логов. Уникальность определяется по набору уровня, компонента, кода/имени события, `extra.error.type`, `extra.error.code`, `extra.error.msg`, HTTP-статуса, `cause_types`, класса исключения и нормализованного сообщения. Результаты проверки никуда не записываются.

## Прокси для Telegram

```yaml
telegram:
  proxy_url_env: TELEGRAM_PROXY_URL
```

В `.env`: `TELEGRAM_PROXY_URL='socks5://user:password@proxy.example.com:1080'` или `http://proxy.example.com:3128`. Пустое/отсутствующее значение означает прямое соединение. Можно заменить ссылку на переменную строкой `proxy_url: socks5://proxy.example.com:1080` в YAML. Одновременно `proxy_url` и `proxy_url_env` использовать нельзя. Разрешены HTTP CONNECT, SOCKS4 и SOCKS5 с явно указанным портом.

Эта настройка относится только к Telegram Bot API. Проверки HTTP, SSH и локальные HTTP-запросы на серверах идут напрямую. Пароль прокси не попадает в отчёты и данные SSH-команд. Для прокси с авторизацией удобнее хранить URL в `.env`.

## Частота, SQLite и применение изменений

- `monitor.interval_seconds: 300` — новый плановый цикл каждые пять минут.
- `monitor.http.total_timeout_seconds: 6` — предел одной HTTP-попытки, включая чтение ответа.
- `monitor.http.attempts: 2` — неудача подтверждается повторной попыткой.
- `monitor.cycle_timeout_seconds: 90` — предел сбора одного цикла; незавершённые данные отмечаются как неполные.
- `monitor.reminders_seconds: 1800` — напоминание о продолжающейся проблеме раз в полчаса.
- `storage.sqlite_path: /data/o3go_monitor.sqlite3` — путь в контейнере; файл лежит в постоянном Docker volume.
- `telegram.session_ttl_days: 30` — срок входа пользователя; изменение хеша или `password_version` отзывает старые сессии.

Полная инструкция — в [README.md](../README.md). После изменения `.env`/YAML: `docker compose up -d --force-recreate o3go_monitor`. Пути, проекты и разрешения автоматически передаются из конфига при каждом SSH-запросе. Команда `docker compose run --rm o3go_monitor validate` проверяет поля и наличие секретов, не подключаясь к серверам.
