# Стенд резервного копирования с RBAC

Linux, Python 3.12+. Зависимости — стандартная библиотека Python.

## Проверка кода и модели

Из корня репозитория:

```bash
cd project
python3 -m unittest discover -v
python3 -m secmod.verify --depth 4
```

`unittest` проверяет RBAC, сравнение с независимой моделью, архив, процессы,
Unix-сокет и CLI. `verify` перебирает состояния сокращённой модели.

## Установка стенда

При остановленной службе установить код, пользователей, права Linux и БД:

```bash
sudo python3 scripts/setup_stand.py
```

## Запуск службы

В отдельном терминале:

```bash
sudo -u secmodd /usr/local/bin/secmodd
```

Остановка службы — `Ctrl+C` в этом терминале.

## Пользователи

| Пользователь | Роли |
| --- | --- |
| `lab_view` | Наблюдатель (`viewer`) — состояние и рабочие логи |
| `lab_op` | Оператор резервного копирования (`operator`) — управление `backup-agent` |
| `lab_eng` | Старший инженер (`senior_operator`) — управление обоими сервисами и интервалами |
| `lab_audit` | Аудитор (`auditor`) — просмотр политики и журнала доступа |
| `lab_admin` | Администратор доступа (`policy_admin`) — настройка доступа |
| `lab_dual` | Оператор и аудитор (`operator`, `auditor`) — роли с ограничением DSD |

## Матрица тестов

Начальная политика, служба запущена. Выполнять строки сверху вниз,
команды в ячейках — по одной. Рабочий каталог — `project`.

Подготовить сессии и установить интервалы в одну секунду:

```bash
sudo -u lab_op secctl session open --roles operator
sudo -u lab_eng secctl session open --roles senior_operator
sudo -u lab_admin secctl session open --roles policy_admin
sudo -u lab_audit secctl session open --roles auditor
sudo -u lab_eng secctl services config set backup-agent interval 1
sudo -u lab_eng secctl services config set integrity-checker interval 1
```

| Название | Что проверяем | Какие команды выполняем |
| --- | --- | --- |
| Права и наследование | Оператор запускает копирование, но получает `DENY / NO_PERMISSION` при остановке проверки. Старший инженер перезапускает копирование через унаследованное право и запускает проверку. Успешные операции возвращают `running`. | `sudo -u lab_op secctl services start backup-agent`<br>`sudo -u lab_op secctl services stop integrity-checker`<br>`sudo -u lab_eng secctl services restart backup-agent`<br>`sudo -u lab_eng secctl services start integrity-checker` |
| Несовместимые назначения — SSD | Назначение административной роли оператору отклоняется: `INVALID / SSD_CONFLICT`. | `sudo -u lab_admin secctl roles assign lab_op policy_admin` |
| Несовместимые активные роли — DSD | Совместная активация даёт `DENY / DSD_CONFLICT`; каждая роль по отдельности активируется успешно. | `sudo -u lab_dual secctl session open --roles operator,auditor`<br>`sudo -u lab_dual secctl session open --roles operator`<br>`sudo -u lab_dual secctl session open --roles auditor` |
| Копия и повреждение файла | После изменения документа появляется новый `CREATED`. Дождаться этой записи перед `corrupt`. После повреждения дождаться `MODIFIED` в журнале проверки; чтение логов можно повторять. | `sudo python3 scripts/demo.py update`<br>`sudo -u lab_op secctl services logs backup-agent --lines 10`<br>`sudo python3 scripts/demo.py corrupt`<br>`sudo -u lab_eng secctl services logs integrity-checker --lines 10` |
| Отзыв роли в открытой сессии | После отзыва следующая команда даёт `DENY / SESSION_NOT_FOUND`. Затем вернуть роль и открыть новую сессию для следующих проверок. | `sudo -u lab_admin secctl roles revoke lab_op operator`<br>`sudo -u lab_op secctl services status backup-agent`<br>`sudo -u lab_admin secctl roles assign lab_op operator`<br>`sudo -u lab_op secctl session open --roles operator` |
| Изоляция средствами Linux | Прямое чтение БД и архива, запись в код и отправка сигнала процессу запрещены: четыре результата `DENIED`. | `sudo python3 scripts/check_isolation.py` |
| Журнал доступа | Видны UID, операция, ресурс, решения `ALLOW / DENY / INVALID` и причины отказов из предыдущих кейсов. | `sudo -u lab_audit secctl audit tail --lines 30` |

## Настройка ролей

Создать роль наблюдателя за одним сервисом и назначить пользователю:

```bash
sudo -u lab_admin secctl roles create backup_reader
sudo -u lab_admin secctl roles grant backup_reader status backup-agent
sudo -u lab_admin secctl roles assign lab_view backup_reader
```

Справка по командам:

```bash
secctl --help
secctl roles --help
secctl constraints --help
```

Коды завершения: `0` — успех, `2` — отказ доступа, `3` — неверный запрос,
`4` — ошибка исполнения или соединения.

## Очистка стенда

Рабочий каталог — `project`. Запускать из основной учётной записи системы
через `sudo`.

Посмотреть план удаления:

```bash
sudo python3 scripts/cleanup_stand.py --dry-run
```

Остановить процессы и удалить пользователей, домашние каталоги, группы,
установленный код, исходные документы, БД, архив, журналы, конфигурацию
и команды `secctl` и `secmodd`:

```bash
sudo python3 scripts/cleanup_stand.py
```

Результат успешной очистки — `Stand removed`.
