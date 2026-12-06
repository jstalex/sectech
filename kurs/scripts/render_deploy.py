#!/usr/bin/env python3
"""Generate ordinary manifests with no secret values or dynamic templates."""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
documents = []
for role in ('auth', 'limiter', 'backend', 'gateway'):
    env = [{'name': 'HTTP_ADDR', 'value': ':8080'}]
    mounts = []
    volumes = []
    ports = [{'name': 'http', 'containerPort': 8080}]
    if role in ('gateway', 'backend'):
        env.append({'name': 'GRPC_ADDR', 'value': ':9090'})
        ports.append({'name': 'grpc', 'containerPort': 9090})
    if role == 'backend':
        env.append({'name': 'REPLICA_ID', 'valueFrom': {'fieldRef': {'fieldPath': 'metadata.name'}}})
    if role in ('auth', 'limiter', 'gateway'):
        keys = ['service-token']
        env.append({'name': 'SERVICE_TOKEN_FILE', 'value': '/run/credentials/service-token'})
        if role == 'auth':
            keys += ['password-hash', 'jwt-key']
            env += [{'name': 'PASSWORD_HASH_FILE', 'value': '/run/credentials/password-hash'},
                    {'name': 'JWT_KEY_FILE', 'value': '/run/credentials/jwt-key'}]
        if role == 'gateway':
            keys += ['tls.crt', 'tls.key']
            env += [{'name': 'AUTH_URL', 'value': 'http://auth:8080'},
                    {'name': 'LIMITER_URL', 'value': 'http://limiter:8080'},
                    {'name': 'BACKENDS', 'value': 'http://backend-0.backend:8080,http://backend-1.backend:8080'},
                    {'name': 'GRPC_BACKENDS', 'value': 'backend-0.backend:9090,backend-1.backend:9090'},
                    {'name': 'HTTPS_ADDR', 'value': ':8443'},
                    {'name': 'TLS_CERT_FILE', 'value': '/run/credentials/tls.crt'},
                    {'name': 'TLS_KEY_FILE', 'value': '/run/credentials/tls.key'}]
            ports.append({'name': 'https', 'containerPort': 8443})
        mounts.append({'name': 'credentials', 'mountPath': '/run/credentials', 'readOnly': True})
        volumes.append({'name': 'credentials', 'secret': {'secretName': 'kurs-credentials',
            'defaultMode': 0o440, 'items': [{'key': key, 'path': key} for key in keys]}})
    container = {'name': role, 'image': f'kurs-{role}:stage04', 'imagePullPolicy': 'Never',
                 'ports': ports, 'env': env,
                 'resources': {'requests': {'cpu': '20m', 'memory': '24Mi'},
                               'limits': {'cpu': '400m', 'memory': '96Mi'}},
                 'securityContext': {'allowPrivilegeEscalation': False,
                                     'readOnlyRootFilesystem': True,
                                     'capabilities': {'drop': ['ALL']}},
                 'readinessProbe': {'httpGet': {'path': '/readyz' if role == 'gateway' else '/healthz', 'port': 'http'},
                                    'initialDelaySeconds': 2, 'periodSeconds': 5},
                 'livenessProbe': {'httpGet': {'path': '/healthz', 'port': 'http'},
                                   'initialDelaySeconds': 5, 'periodSeconds': 10}}
    if mounts:
        container['volumeMounts'] = mounts
    pod = {'automountServiceAccountToken': False,
           'securityContext': {'runAsNonRoot': True, 'runAsUser': 65532, 'runAsGroup': 65532,
                               'fsGroup': 65532, 'seccompProfile': {'type': 'RuntimeDefault'}},
           'containers': [container]}
    if volumes:
        pod['volumes'] = volumes
    documents += [{'apiVersion': 'apps/v1', 'kind': 'StatefulSet' if role == 'backend' else 'Deployment',
                    'metadata': {'name': role, 'namespace': 'kurs', 'labels': {'app': role}},
                    'spec': {'replicas': 2 if role == 'backend' else 1,
                             'selector': {'matchLabels': {'app': role}},
                             'template': {'metadata': {'labels': {'app': role}}, 'spec': pod}}},
                  {'apiVersion': 'v1', 'kind': 'Service',
                    'metadata': {'name': role, 'namespace': 'kurs'},
                    'spec': {'type': 'ClusterIP', 'selector': {'app': role},
                             'ports': [{'name': p['name'], 'port': p['containerPort'],
                                        'targetPort': p['name']} for p in ports]}}]
    if role == 'backend':
        documents[-2]['spec']['serviceName'] = 'backend'
        documents[-2]['spec']['podManagementPolicy'] = 'Parallel'
        documents[-1]['spec']['clusterIP'] = 'None'
    if role == 'gateway':
        routing = {'AUTH_URL', 'LIMITER_URL', 'BACKENDS', 'GRPC_BACKENDS'}
        data = {item['name']: item['value'] for item in env if item['name'] in routing}
        container['env'] = [item for item in env if item['name'] not in routing]
        container['envFrom'] = [{'configMapRef': {'name': 'gateway-routing'}}]
        documents.append({'apiVersion': 'v1', 'kind': 'ConfigMap',
                          'metadata': {'name': 'gateway-routing', 'namespace': 'kurs'}, 'data': data})

# JSON is a valid YAML representation, kept as a Kubernetes List for readability
# and deterministic generation with no additional Python dependencies.
output = ROOT / 'deploy' / 'apps.json'
output.write_text(json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': documents}, indent=2) + '\n')
print(output)
