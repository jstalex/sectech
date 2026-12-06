# Повторное выполнение

Основная реализация: ветка `kurs/go-minikube-devsecops`, выпуск
`b746c3a1670adc917319cda10d5f98e11d8e8582`.
Доверенный builder: `c5bc42dba6d212067efd1de3641cb0de846fe1e9`.
Дополнительные локальные скрипты и итоговые материалы лежат рядом в `kurs/`.
Команды ниже выполняются из корня репозитория. Нужны Docker, Minikube,
kubectl, Helm, Go 1.27.4, Python с PyYAML/requests и версии сканеров
из `environment.md` / отчёта. Не запускайте одновременно Minikube и Dojo
на Docker VM с 4 GiB памяти.

## GitHub

Повторно запустить `Kurs CI` / `Kurs Release` через Actions → Run workflow
в ветке курсовой. Все команды CI и выпуска находятся в трёх
`.github/workflows/kurs-*.yml`. Новый запуск даёт новые immutable digest и
attestations; не подменять ими реестр старого проверенного выпуска.
Отрицательный PR #7 был исправлен; для повторения отказа нужен новый
учебный дефект в отдельной ветке. Не сливать его в main.

## Локальные процессы

```sh
export GOTOOLCHAIN=go1.27.4
python3 kurs/scripts/local_demo.py --run repeat-native-01 --duration 10s --concurrency 16
```

Каждый новый опыт требует нового run ID. Учётные данные генерируются
локально в `kurs/.private`, процессами управляет сам скрипт.

## Сохранённый Minikube

```sh
export KURS_ROOT="$PWD/kurs"
export MINIKUBE_HOME="$KURS_ROOT/.private/minikube"
export KUBECONFIG="$KURS_ROOT/.private/kubeconfig-course"
minikube -p kurs-go start --keep-context --force
kubectl --context=kurs-go -n kurs get pods
python3 kurs/scripts/kube_checks.py --run repeat-kube-01
python3 kurs/scripts/verify_cluster.py --run repeat-cluster-01
```

Для чистого стенда создать профиль с параметрами из отчёта; отдельно
сгенерировать `go run ./cmd/devsetup -out <private-dir>` из `kurs/app`.
Создать namespace из `kurs/release/k8s/namespace.yaml`, затем Secret
`kurs-credentials` через `kubectl create secret generic --from-file`
с ключами `service-token`, `password-hash`, `jwt-key`, `tls.crt`, `tls.key`
из нового набора. Приватный пароль и CA остаются только у клиента.
Не применять манифесты с ещё не созданным Secret.

Перед применением release-каталога проверить скачанные bundles:
`python3 kurs/scripts/verify_release.py --artifacts <extracted-dir>
--source b746c3a1670adc917319cda10d5f98e11d8e8582 --run repeat-policy-01
--gh <path-to-gh>`. Затем применить `kurs/release/k8s/` и дождаться
rollout всех Deployment и StatefulSet. Сам JSON SBOM без подписи не
считается проверкой происхождения. Для чистого стенда отдельно установить
Prometheus, Falco и настройки control plane из соответствующих каталогов
и `cluster_security.py`; `verify_cluster.py` ожидает эти компоненты.

## DefectDojo

Для уже сохранённых данных использовать существующий `.private/dojo.env`;
не генерировать новые ключи поверх старой БД.

```sh
minikube -p kurs-go stop
docker compose --env-file kurs/.private/dojo.env -f kurs/dojo/compose.yaml up -d
```

Веб-интерфейс: http://127.0.0.1:18090. Пароль администратора хранится
в приватном env. При новом развёртывании `python3 kurs/dojo/setup_private.py`
создаёт файл только если его ещё нет. API token записывается пользователем
в `.private/dojo-api-token` (права 600). `import_checks.py` создаёт учебные
объекты, `reimport_checks.py baseline-ci|fixed` повторяет импорт. Для нового
набора изменить IDs/run-каталоги в этих сценариях; текущие scripts
соответствуют сохранённому опыту и не являются универсальным мигратором.
Остановить Compose без `down -v`, чтобы сохранить историю.

## Отчёт и доказательства

`kurs/report/Курсовая_Парфёнов.docx` — итоговый документ.
`kurs/evidence/<run-id>/` — первичные результаты с контрольными суммами.
Секреты, etcd snapshot, kubeconfig и backup БД находятся только в `.private`
и не публикуются. Новые проверки сохраняйте под новым run ID.
