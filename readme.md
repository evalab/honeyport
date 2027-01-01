# Honeyport

Honeyport — сервис на Go для имитации сетевых служб на отдельном IP. Он принимает подключения, отвечает на ограниченный набор команд и записывает события в JSONL. Доступа к ОС, базам данных, почте и Docker клиент не получает.

## Запуск

Измените `listen_ip` и порты в `config.example.json`:

```sh
go run ./cmd/honeyport -config config.example.json
```

Журнал пишется в stdout и файл `events.file`; каталог для файла должен существовать. `events.queue_size` задаёт размер очереди записи. Если очередь заполнена, новые события теряются, а число потерь выводится в stderr. Сигнал SIGHUP переоткрывает файл после ротации. Для портов ниже 1024 на Linux нужны права привязки к таким портам. Инструкция для systemd и контейнера находится в [deploy/readme.md](deploy/readme.md).

Неожиданная ошибка слушателя завершает процесс с ненулевым кодом. Ошибки обработки отдельного соединения записываются как `handler_error`, ошибки закрытия и отправки ответа — как события с исходом `failed`. Если запись JSONL завершилась ошибкой, процесс сообщает о ней при остановке.

## Поддержка протоколов

| Модуль | Поддерживаемый путь |
|---|---|
| HTTP, WordPress, API, Docker API | Один HTTP запрос; вход WordPress/API и защищённое действие Docker получают отказ. Docker API поддерживает пути с версией, `/version` и пустой список контейнеров. Сценарии HTTP выбираются через `scenarios`. |
| SSH | Обмен ключами; попытки входа по паролю, ключу и keyboard-interactive, всегда отказ. |
| FTP | USER и PASS, всегда отказ. |
| SMTP, IMAP | Команды входа и STARTTLS при наличии сертификата; всегда отказ. Не отправляет почту. |
| Redis | RESP, PING и AUTH; всегда отказ. |
| PostgreSQL | Startup, запрос пароля и отказ. |
| MySQL/MariaDB | Начальный пакет, ответ клиента и отказ. |
| VNC | RFB 3.8, запрос пароля и отказ. |
| MongoDB | OP_MSG/OP_QUERY, hello и отказ на команды авторизации. |
| SMB | SMB2 negotiate и session setup на 445; NetBIOS session request на 139. Вход получает отказ. |
| RDP | X.224, TLS, CredSSP и попытка входа NTLM по TCP с отказом. По UDP — начальное согласование SYN/ACK без передачи данных сеанса. |

Для SMTP/IMAP поле `starttls` содержит `cert` и `key`. Для портов 465/993 поле `tls` включает TLS с самого начала. Для RDP `starttls` задаёт сертификат, применяемый после X.224; если поле отсутствует, создаётся временный самоподписанный сертификат. Поле `tls` на слушателе RDP использовать нельзя.

RDP не создаёт рабочий стол или полноценный UDP-сеанс; совместимость с обычным RDP-клиентом пока не подтверждена. Для SMB и MongoDB проверены обмены в тестах, но совместимость с обычными клиентами ещё не подтверждена. Обработчики вынесены в пакеты `internal/module/*` и подключаются через общий реестр. План и границы описаны в [architecture.md](architecture.md).

## Проверки

```sh
go test ./...
go test -race ./...
golangci-lint run ./...
```

Контейнерный тест требует работающего Docker или совместимого движка. Сборка образа: `docker build -f Containerfile -t honeyport:local .`.

Полный набор тестов можно запустить внутри Linux-контейнера из корня проекта:

```sh
docker run --rm --mount type=bind,src="$PWD",dst=/src,readonly \
  -w /src golang:1.27 go test -race ./...
```

Для проверки собранного бинарного файла используйте отдельную конфигурацию с непривилегированными портами. Контейнеры разделяют сеть, поэтому порты не публикуются на хосте:

```sh
docker build -f Containerfile -t honeyport:local .
docker run -d --rm --name honeyport-smoke \
  --mount type=bind,src="$PWD/deploy/smoke-config.json",dst=/config.json,readonly \
  honeyport:local -config /config.json
docker run --rm --network container:honeyport-smoke \
  --mount type=bind,src="$PWD/deploy/smoke-config.json",dst=/config.json,readonly \
  --mount type=bind,src="$PWD/deploy/smoke.py",dst=/smoke.py,readonly \
  python:3.13-alpine python /smoke.py
docker logs honeyport-smoke
docker stop honeyport-smoke
```

Сценарий проверяет подключение ко всем 13 TCP-модулям, начальное согласование RDP по UDP, отказ во входе FTP, SMTP, IMAP, Redis, WordPress/API и VNC, а также отказ на защищённое действие Docker API. Тесты Go дополнительно проверяют обмен и отказ во входе SSH, MySQL, PostgreSQL, MongoDB, SMB и RDP. Для MySQL, Redis, VNC, MongoDB, SMB и RDP совместимость с обычными клиентами пока не подтверждена. Ранее локальный Linux-контейнер также проверялся с `curl`, `ssh`, Python `smtplib` и `imaplib`, `psql` и `docker version`; проверено переоткрытие журнала после SIGHUP. Unit systemd нужно проверить на Linux-хосте с отдельным IP.
