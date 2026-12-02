# Практическая работа 8

Задания 8.1–8.2: ingress-nginx + ModSecurity + OWASP CRS, собственные правила, отдельный Discovery Ingress, аудит на PVC, allowlist внутренних IP и Istio + Coraza WasmPlugin.
Workflow создаёт одноразовый minikube и удаляет его в конце. Проверки отправляют запросы только в собственный тестовый httpbin.
DetectionOnly и allowlist включаются глобальными правилами по Host конкретных Ingress. Пользовательские аннотации snippet для этого не включаются.
