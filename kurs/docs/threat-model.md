# Модель угроз — первоначальная версия

Активы: учётные данные, JWT/service secrets, целостность запросов,
доступность шлюза, исходный код, зависимости, образы, SBOM/provenance,
данные etcd и права CI. Стенд содержит только учебные данные.

Нарушители: неаутентифицированный клиент, пользователь с валидным JWT,
скомпрометированный backend, автор недоверенного PR, поставщик
скомпрометированной зависимости/образа. Администратор ноутбука доверенный.

Границы доверия: клиент→gateway, gateway→внутренние сервисы,
Pod→API/узел, PR→CI, builder→registry, registry→локальный deployment.

| ID | Угроза и путь | Мера | Проверка | Остаточный риск |
|---|---|---|---|---|
| T01 | подделка/истечение JWT, alg confusion | фиксированный HS256, issuer/audience/exp, короткий TTL | неверный alg/signature/aud/expired отклонены | утечка signing key требует ротации |
| T02 | перебор login и избыточные запросы | лимиты тела/времени, rate limit, bounded cache | 429, oversized body, timeout | одноузловой стенд не обеспечивает DDoS-защиту оператора |
| T03 | SSRF/open proxy | allowlist upstream из конфигурации, фиксированные маршруты | URL/query/header не меняют upstream | компрометация конфигурации администратором |
| T04 | обход аутентификации через X-User/Forwarded | недоверенные заголовки удаляются, subject только из auth | forged header без JWT → 401 | межсервисный HTTP не шифруется в первой версии |
| T05 | утечка токенов в backend/логах | удаление Authorization/Cookie, запрет логирования тел/секретов | backend echo и поиск в логах | ошибочная будущая диагностика |
| T06 | отказ auth/limiter ведёт к обходу | fail closed, deadline, отмена context | остановленный/медленный сервис → отказ | зависимость доступности шлюза от двух сервисов |
| T07 | конкурентный доступ и рост ключей limiter | mutex/atomic, TTL, bounded entries | race, параллельные запросы, очистка | лимиты локальны для одной реплики limiter |
| T08 | запуск shell/контейнерный breakout | restricted Pod, nonroot, seccomp; Falco | запрет privileged, тестовый shell→alert | Falco обнаруживает, но не блокирует автоматически |
| T09 | lateral movement Pod→Pod/API | Calico NetworkPolicy, RBAC, нет SA token | allow/deny, can-i | узел и администратор доверенные |
| T10 | утечка etcd/backup | TLS, file permissions, snapshot вне Git | конфиги + restore в отдельном профиле | backup содержит секреты, требует защиты |
| T11 | вредоносный PR крадёт release token | read-only PR permissions, release isolation | inspection workflows, negative tests | доверие GitHub и разрешённым Actions |
| T12 | подмена зависимости | pinned versions/checksums, Trivy, SBOM | уязвимая зависимость найдена/обновлена | неизвестные CVE сканер не исключает |
| T13 | подмена контейнера/тега | digest, Cosign, signer/issuer policy | чужой signer/digest отклонён | доверенный builder может содержать дефектный код |
| T14 | ложное заявление SLSA L3 | матрица актуальных требований и проверяемая provenance | identity, build isolation, verify | сертификацию третьей стороны не заявляем |
| T15 | потеря/подмена доказательств | immutable run IDs, SHA256, связь commit/run/digest | проверка manifest | хэш без доверенного хранения не доказывает авторство |

Метод оценки: риск = вероятность (1–3) × влияние (1–3); подробные оценки
и обновление остаточного риска выполняются после реализации. До экспериментов
не присваиваются измеренные вероятности или проценты эффективности.
