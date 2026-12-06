# Архитектура учебного решения

## Размещение

```mermaid
flowchart LR
  C[Клиент HTTPS / HTTP2 и gRPC] --> G[Go gateway]
  G --> A[Go auth: JWT]
  G --> L[Go limiter: token bucket]
  G --> B1[Backend replica 1]
  G --> B2[Backend replica 2]
  P[Prometheus] --> G
  F[Falco: события Linux] -.наблюдает.-> G
  CI[GitHub Actions] --> R[GHCR: образ, SBOM, подпись, provenance]
  R --> V[Локальная проверка signer и digest]
  V --> G
```

Локально — Minikube `kurs-go`, namespace `kurs`. Приложение состоит из
одного Go-модуля и четырёх небольших программ, backend имеет две реплики.
Falco размещается в собственном namespace с необходимыми привилегиями;
они не выдаются приложению. Prometheus собирает метрики. DefectDojo
запускается отдельно через Compose по необходимости.

## Контракты

| Сервис | Контракт | Ограничения |
|---|---|---|
| gateway | /healthz, /readyz, /metrics; /auth/login; защищённый /api/echo; TLS HTTP/2; gRPC Health Check | лимит тела и времени, allowlist upstream, никакого URL из пользовательского ввода |
| auth | POST /login, POST /verify | bcrypt хэш пароля из Secret, JWT HS256, строгие issuer/audience/expiry/alg; ключ только у auth |
| limiter | POST /check | идентификатор только после проверки JWT; внутренний service token, ограниченное число ключей и очистка по TTL |
| backend | HTTP /echo и gRPC Health Check | фиксированный ответ с replica ID, нет shell/команд/ФС/API Kubernetes |

JWT возвращается клиенту, но не попадает в журналы и evidence. Gateway
проверяет токен через auth и только после этого передаёт subject в limiter.
Внешние заголовки X-User/X-Forwarded-* не являются источником доверия.
Внутренние служебные вызовы используют отдельный Secret и NetworkPolicy.
При недоступности auth/limiter запрос отклоняется (fail closed).
Состояние limiter хранится в памяти; между рестартами не сохраняется.

Балансировка — atomic round-robin по фиксированному allowlist двух upstream.
Gateway удаляет внешние Authorization/Cookie перед отправкой в backend,
создаёт доверенный идентификатор запроса и передаёт подтверждённый subject.
Сервисы не принимают произвольные команды/URL/имена файлов от клиента.

## Порты и доступ

HTTP gateway 8080 для внутренних probes; внешний HTTP/2 проверяется
через TLS listener 8443. gRPC listener 9090 работает с TLS во внешней
проверке. Auth 8081, limiter 8082, backend HTTP 8083 и gRPC 9093.
Клиентский доступ — localhost port-forward, без публичного ingress.
В CI порты назначаются тестовым сервером автоматически.

Для gRPC используем стандартный grpc.health.v1.Health/Check; gateway
проксирует его через клиент backend. Это настоящий unary RPC без
собственной генерации protobuf и без усложнения бизнес-логики.

## Сеть и безопасность

Default-deny для namespace, точечные разрешения gateway→auth/limiter/backend,
DNS и Prometheus→metrics. Запрет остальных соединений подтверждается
реальными тестами. Приложению запрещены root, privileged, hostPath и
автомонтирование ServiceAccount token; root filesystem read-only,
capabilities ALL drop, seccomp RuntimeDefault, ресурсы ограничены.
Falco и диагностические Pod отделены от namespace приложения.

На первом этапе внутренний HTTP в отдельной сети не шифруется;
это остаточный риск, NetworkPolicy не является заменой шифрованию.
TLS-защита внешнего HTTP/2 и gRPC подтверждается проверками сертификата.

## CI и выпуск

PR: go test/race/vet → Semgrep → Trivy SCA → Checkov → image build/scan.
Отчёты сохраняются и при срабатывании gate. Сборка учебного уязвимого
примера не получает release-права. Без pull_request_target с чужим кодом.

Release: отдельный reusable builder с фиксированными инструментами,
минимальными правами, SBOM CycloneDX, Cosign и provenance. Финальный
workflow и его identity проверяются перед локальным запуском образа
по digest. Отдельная матрица SLSA составляется до заявления Build L3.

## Приёмка

Позитивные и негативные проверки контрактов, реальный HTTP/2, RPC,
балансировка двух реплик, ограничение 429, race-тесты и метрики.
Нагрузочный тест отдельно измеряет чистый backend и полный путь gateway
с auth/limiter, чтобы различать стоимость функций. Ориентир ~10000 req/s
не объявляется выполненным по более простому сценарию.
