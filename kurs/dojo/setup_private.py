#!/usr/bin/env python3
"""Generate private first-boot credentials without logging their values."""
import pathlib
import secrets

root=pathlib.Path(__file__).resolve().parents[1]
dest=root/'.private/dojo.env'
dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
password=secrets.token_urlsafe(24)
values={'DD_DATABASE_PASSWORD':password,
        'DD_DATABASE_URL':'postgresql://dojo:'+password+'@postgres:5432/dojo',
        'DD_SECRET_KEY':secrets.token_urlsafe(48),
        'DD_CREDENTIAL_AES_256_KEY':secrets.token_urlsafe(24),
        'DD_ADMIN_PASSWORD':secrets.token_urlsafe(24),
        'DD_JIRA_WEBHOOK_SECRET':secrets.token_urlsafe(32)}
with dest.open('x') as f:
    dest.chmod(0o600)
    f.write(''.join(k+'='+v+'\n' for k,v in values.items()))
print('Private Dojo environment created; no values logged')
