# Развёртывание на Linux

1. Назначьте серверу отдельный IP для имитации. Укажите его в `listen_ip` файла `/etc/honeyport/config.json`. Сервис привязывает слушатели только к этому адресу.
2. Соберите бинарный файл: `CGO_ENABLED=0 GOOS=linux go build -o honeyport ./cmd/honeyport`. Установите его как `/usr/local/bin/honeyport`.
3. Создайте `/etc/honeyport/config.json` по образцу `config.example.json`. Для SMTP/IMAP STARTTLS задайте `starttls.cert` и `starttls.key`; для HTTPS и почты на 465/993 задайте `tls.cert` и `tls.key`. Для RDP `starttls` задаёт сертификат после X.224; без него создаётся временный сертификат при запуске.
4. Установите `honeyport.service` в `/etc/systemd/system/`, затем выполните `systemctl daemon-reload` и `systemctl enable --now honeyport`.
5. Журнал задайте как `/var/log/honeyport/events.jsonl`. `LogsDirectory` создаёт каталог; stdout доступен через `journalctl -u honeyport`. Установите `honeyport.logrotate` в `/etc/logrotate.d/honeyport`: после переименования журнала он посылает SIGHUP через `systemctl reload honeyport`.
6. Откройте входящие порты только на отдельном IP. Ограничьте исходящие подключения процесса средствами межсетевого экрана, если они не нужны.

Перед запуском убедитесь, что адрес назначен интерфейсу и выбранные порты свободны. Порты ниже 1024 доступны сервису через `CAP_NET_BIND_SERVICE`. Сертификат и ключ должны быть доступны системному пользователю сервиса. При замене конфигурации перезапустите сервис; SIGHUP переоткрывает только журнал.

Локальная сборка контейнера: `docker build -f Containerfile -t honeyport:local .`. Контейнер запускается от UID 65532; каталог для `events.file` должен быть доступен этому UID на запись. Для низких портов ему потребуется право привязки к привилегированным портам. IP, переданный в `listen_ip`, должен существовать внутри сетевого пространства контейнера; при использовании отдельного IP проще запускать systemd unit на хосте.
