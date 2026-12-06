# Go-сервисы

Собственные программы: `cmd/gateway`, `cmd/auth`, `cmd/limiter`, `cmd/backend`.
Служебные команды: `cmd/devsetup` (локальные временные секреты и TLS),
`cmd/loadtest` (ограниченная нагрузка без вывода токена).

Требуется Go toolchain из go.mod. Зависимости зафиксированы go.mod/go.sum.

```sh
go test ./... -count=1 -timeout=90s
go test -race ./... -count=1 -timeout=120s
go vet ./...
go build ./cmd/...
go run ./cmd/devsetup -out ../.private/local
```

Последняя команда принимает только новый каталог, создаёт файлы 0600
в каталоге 0700 и не печатает секреты. Не копировать каталог в Git/evidence.
Все значения учебные, срок сертификата 7 дней.

Переменные роли:

| Роль | Конфигурация |
|---|---|
| все | HTTP_ADDR, значение по умолчанию зависит от роли |
| auth | AUTH_USERNAME, PASSWORD_HASH_FILE, JWT_KEY_FILE, SERVICE_TOKEN_FILE |
| limiter | SERVICE_TOKEN_FILE, RATE_RPS, RATE_BURST |
| gateway | SERVICE_TOKEN_FILE, AUTH_URL, LIMITER_URL, BACKENDS (через запятую), GRPC_BACKENDS, TLS_CERT_FILE, TLS_KEY_FILE, HTTPS_ADDR, GRPC_ADDR |
| backend | REPLICA_ID, GRPC_ADDR |

Предпочтительно передавать секреты через *_FILE (в Kubernetes Secret volume).
Внешний TLS обязателен для gateway. Внутренний HTTP не должен публиковаться
за пределы учебного стенда; его порт предназначен для probes и метрик.

JWT имеет TTL 5 минут, issuer kurs-auth и audience kurs-gateway; auth
проверяет HS256 и обязательный exp. Вход ограничивается общей login-корзиной,
защищённые HTTP и gRPC — корзиной подтверждённого subject. Состояние лимитов
не распределённое и не сохраняется при рестарте.

Loadtest — closed-loop, измеряет реальный результат данной среды. 429 и 5xx
считаются ошибками; отдельно фиксируются все HTTP-коды и success.
Начальные RPS/Burst не подходят для теста 10000 req/s: нагрузочный
эксперимент должен отдельно зафиксировать изменённые лимиты, не выдавая
отклонённые запросы за полезную пропускную способность.
