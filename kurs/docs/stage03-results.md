# Этап 3. Фактические результаты

Дата: 06.12.2026. macOS ARM64, Go 1.27.4. Это нативный локальный запуск,
а не выполнение внутри Kubernetes и не GitHub Actions.

| Проверка | Результат | Первичный артефакт |
|---|---|---|
| race-тесты | 31 PASS включая подтесты, FAIL нет | stage03-verification/tests/race.stdout.log |
| go vet | exit 0 | stage03-verification/tests/vet.json |
| сборка всех cmd | exit 0 | stage03-native/tests/build.command.json |
| HTTP/2 поверх TLS | HTTP/2.0, status 200 | race.stdout.log: TestActualHTTP2 |
| gRPC поверх TLS | anonymous → Unauthenticated, token → SERVING | race.stdout.log: TestActualGRPCOverTLS |
| JWT | неправильные подпись/alg/issuer/audience/nbf/expiry отклонены | TestJWTValidation |
| лимиты | третья заявка при burst=2 → 429; TTL/bounded map | TestGatewayRateLimit, TestLimiterConcurrencyTTLAndBound |
| fail-closed | auth/limiter недоступны → 503 | TestGatewayDependenciesFailClosed |
| балансировка | две разные реплики; 5/5 в детерминированном тесте | TestGatewayBalancesAndStripsCredentials, replicas.json |
| защита данных | JWT и Cookie не пересылаются в backend | tests + local_demo checks.json |
| метрики | Prometheus exposition доступен | metrics-before-load.txt |
| завершение | остановлены только пять процессов курсовой | process-cleanup.json |

Все каталоги stage03 находятся в `kurs/evidence/20261206-...`.

## Нагрузка

| Сценарий | Время | Клиенты | Успешные запросы | RPS | p95 |
|---|---:|---:|---:|---:|---:|
| HTTP backend напрямую | 3 с | 8 | 196633 | 65541.0 | 0.24 мс |
| HTTPS gateway + auth + limiter | 3 с | 8 | 23299 | 7766.2 | 1.73 мс |

Полный JSON хранит длительность высокой точности, p50/p95/p99, HTTP-коды
и условия. Краткая таблица округлена. В обоих сценариях HTTP-ошибок нет.
Клиент closed-loop; последние запросы, отменённые общим deadline, исключены,
что отражено в metadata измерения. Чистый backend нельзя использовать
как подтверждение производительности аутентифицированного шлюза.

Ограничения: короткий эксперимент, общий ноутбук с действующими старыми
кластерами, нет изоляции CPU. Ориентир ~10000 req/s не достигнут на полном
пути. Повторный более длинный эксперимент в Minikube будет отдельным run.
Объём исходного Go включая тесты/devtools 1408 строк; это отдельно
зафиксировано, не выдано за ~3000 строк из описания задания.

Скриншотов этих локальных терминальных проверок пока нет. Машинные отчёты
и команды сохранены; настоящие снимки следует получить при доступе к
терминалу либо при воспроизведении команд в журнале GitHub Actions.
