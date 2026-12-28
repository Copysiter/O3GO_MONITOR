# Переход с O3GO Pulse на O3GO Monitor

Этот раздел нужен только для уже развёрнутой версии O3GO Pulse. Переименование
исходников не перемещает существующие Docker volume и журнал действий на
наблюдаемых серверах.

## SQLite

Остановите старый бот (он работал в Compose-проекте `o3go-pulse`):

```bash
docker ps --filter label=com.docker.compose.project=o3go-pulse
docker stop o3go-pulse-pulse-1
```

После остановки старого бота выполните из папки `o3go_monitor`:

```bash
docker compose build
docker compose create o3go_monitor
docker volume inspect o3go-pulse_pulse_data > /dev/null
docker compose run --rm -T --volume o3go-pulse_pulse_data:/previous:ro \
  --entrypoint python o3go_monitor - <<'PY'
import sqlite3
from pathlib import Path

source = Path('/previous/pulse.sqlite3')
target = Path('/data/o3go_monitor.sqlite3')
if not source.is_file() or target.exists():
    raise SystemExit('Нужны прежняя база и новая установка без o3go_monitor.sqlite3; ничего не перезаписано.')
old = sqlite3.connect(source.as_uri() + '?mode=rw', uri=True)
new = sqlite3.connect(target)
try:
    old.backup(new)
finally:
    new.close()
    old.close()
print('SQLite перенесена в o3go_monitor.sqlite3.')
PY
```

Старый volume `o3go-pulse_pulse_data` остаётся как резервная копия. Новый
volume называется `o3go_monitor_data`, файл внутри —
`/data/o3go_monitor.sqlite3`. SQLite backup API читает согласованный снимок
вместе с WAL, поэтому отдельные WAL/SHM-файлы переносить не нужно. Прежняя
база открывается без создания нового файла; новый файл получает UID
пользователя контейнера.

## Журнал действий на серверах

Пока старый бот остановлен, дождитесь завершения начатых действий на серверах.
На каждом из двух серверов перенесите журнал действий из
`/var/lib/o3go-pulse-probe` в `/var/lib/o3go_monitor-probe` **до запуска**
нового бота:

```bash
sudo python3 - <<'PY'
from pathlib import Path

old = Path('/var/lib/o3go-pulse-probe')
new = Path('/var/lib/o3go_monitor-probe')
if old.exists():
    if new.exists():
        raise SystemExit('Оба каталога уже существуют; сначала сверьте журналы, ничего не перезаписывайте.')
    old.rename(new)
    print('Журнал действий перенесён с сохранением прав.')
PY
```

Этот каталог создаётся только после первого разрешённого `start`/`restart`.
Если его нет, переносить нечего.

## Имя переменной и запуск

Если внешний скрипт задавал путь к конфигурации через `PULSE_CONFIG`,
переименуйте переменную в `O3GO_MONITOR_CONFIG`. Обычно она не используется:
конфигурация по умолчанию — `config/services.yml` в папке проекта.

После переноса данных запустите новый Compose-проект:

```bash
docker compose up -d o3go_monitor
```

Старый контейнер `o3go-pulse-pulse-1` не запускайте параллельно с новым.
После проверки нового отчёта старые контейнер, сеть и volume можно удалить
отдельно; инструкция сама их не удаляет.
