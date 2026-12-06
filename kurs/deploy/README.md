# Локальный Kubernetes

Профиль `kurs-go`, namespace `kurs`, отдельный kubeconfig вне Git.
Не использовать текущий глобальный context по умолчанию.

1. Создать новый приватный набор devsetup либо использовать выделенный
   набор курсовой; реальные секреты не в YAML.
2. Собрать четыре образа с `--build-arg SERVICE=gateway|auth|limiter|backend`.
3. Загрузить образы именно в Minikube `-p kurs-go`.
4. Применить namespace с restricted Pod Security.
5. Создать Secret `kurs-credentials` через `kubectl create secret generic
   --from-file=...`, не сохраняя выведенный Secret в evidence.
6. Применить deployments/services/networkpolicy; дождаться Ready.
7. Использовать localhost port-forward и проверенный локальный CA.

Приложение не требует доступа к Kubernetes API. automountServiceAccountToken
отключён. Для Falco/мониторинга используются отдельные namespaces и
отдельные минимальные разрешения. Временный доступ probe Pod открывается
только именованной тестовой политикой и затем удаляется.
