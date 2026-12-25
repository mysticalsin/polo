# -*- coding: utf-8 -*-
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import urllib.error
from urllib.parse import parse_qsl, quote, urlparse
import urllib.request

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

from .mixins import (
    NoRedirectHandler,
    _host_matches_allowlist,
    _parse_csv_env,
    assert_human_actor,
    is_airgapped_mode,
    is_url_allowed_by_egress_policy,
    set_rls_company,
)

_TENANT_KEY_INTERNAL_TOKEN = object()
_KMS_HTTP_TIMEOUT_SECONDS = 15
_VAULT_SEGMENT_RE = re.compile(r'^[A-Za-z0-9._-]+$')
# HIGH-4: Strictly validate AWS region tokens (e.g. eu-west-1, us-gov-west-1, eu-isoe-west-1)
# to prevent URL-authority injection via tenant-supplied AWS KMS ARNs.
_AWS_REGION_RE = re.compile(r'^[a-z]{2}(?:-[a-z0-9]+)+-\d+$')
_VALID_KEK_PROVIDERS = frozenset({
    'local_kek',
    'vault_transit',
    'aws_kms',
    'azure_kv',
    'pkcs11_hsm',
})


def _same_origin(url_a, url_b):
    pa = urlparse((url_a or '').strip())
    pb = urlparse((url_b or '').strip())
    if not pa.scheme or not pa.hostname or not pb.scheme or not pb.hostname:
        return False
    port_a = pa.port or (443 if pa.scheme == 'https' else 80)
    port_b = pb.port or (443 if pb.scheme == 'https' else 80)
    return (
        pa.scheme.lower() == pb.scheme.lower()
        and pa.hostname.lower() == pb.hostname.lower()
        and port_a == port_b
    )


def _assert_kms_host_allowed(url, provider, env=None):
    """CRITICAL-3 & HIGH-4: Pin KMS destination host server-side so tenant-supplied kek_uri
    can NEVER exfiltrate VAULT_TOKEN, AZURE_KV_ACCESS_TOKEN, AWS credentials, or POLO_S2S_SECRET
    to an attacker-controlled endpoint."""
    parsed = urlparse((url or '').strip())
    host = (parsed.hostname or '').lower().strip()
    netloc = (parsed.netloc or '').lower().strip()
    if parsed.scheme not in ('http', 'https') or not host:
        raise ValidationError(f'{provider}: invalid KMS URL.')
    if parsed.username is not None or parsed.password is not None:
        raise ValidationError(f'{provider}: embedded URL credentials (userinfo) are strictly forbidden.')

    allowed_hosts = _parse_csv_env('POLO_KMS_ALLOWED_HOSTS')
    if allowed_hosts and _host_matches_allowlist(host, netloc, allowed_hosts):
        return

    if provider == 'vault_transit':
        vault_addr = (os.environ.get('VAULT_ADDR') or '').strip()
        if vault_addr and _same_origin(url, vault_addr):
            return
        raise ValidationError(
            f'Fail-closed KMS host pinning: Vault Transit host "{netloc}" does not match '
            f'server-configured VAULT_ADDR or POLO_KMS_ALLOWED_HOSTS.'
        )

    if provider == 'aws_kms':
        pinned_aws = (os.environ.get('AWS_KMS_ENDPOINT_URL') or '').strip()
        if pinned_aws and _same_origin(url, pinned_aws):
            return
        if parsed.scheme == 'https' and re.match(
            r'^kms\.[a-z]{2}(?:-[a-z0-9]+)+-\d+\.amazonaws\.com(?:\.cn)?$', host
        ):
            return
        raise ValidationError(
            f'Fail-closed KMS host pinning: AWS KMS host "{netloc}" is not an official '
            f'HTTPS kms.<region>.amazonaws.com endpoint or server-configured AWS_KMS_ENDPOINT_URL.'
        )

    if provider == 'azure_kv':
        if parsed.scheme == 'https' and (
            host.endswith('.vault.azure.net') or host.endswith('.managedhsm.azure.net')
        ):
            return
        raise ValidationError(
            f'Fail-closed KMS host pinning: Azure Key Vault host "{netloc}" must be an HTTPS '
            f'*.vault.azure.net / *.managedhsm.azure.net endpoint or listed in POLO_KMS_ALLOWED_HOSTS.'
        )

    if provider == 'pkcs11_hsm':
        for env_key in ('POLO_HSM_PROXY_URL', 'POLO_ENGINE_URL'):
            pinned = (os.environ.get(env_key) or '').strip()
            if pinned and _same_origin(url, pinned):
                return
        raise ValidationError(
            f'Fail-closed KMS host pinning: PKCS#11 HSM host "{netloc}" does not match '
            f'POLO_HSM_PROXY_URL, POLO_ENGINE_URL, or POLO_KMS_ALLOWED_HOSTS.'
        )


def _is_strict_kek_environment():
    """Return True whenever running in production, staging, air-gapped, silo, or RLS-enforced mode."""
    env_name = (os.environ.get('POLO_ENV') or os.environ.get('ODOO_ENV') or '').strip().lower()
    if env_name in ('production', 'prod', 'staging'):
        return True
    dep_mode = (os.environ.get('POLO_DEPLOYMENT_MODE') or '').strip().lower()
    if dep_mode in ('onprem_airgapped', 'saas_silo'):
        return True
    rls_flag = (os.environ.get('POLO_RLS_ENABLED') or '').strip().lower()
    return rls_flag in ('1', 'true', 'yes', 'on')


def _local_kek_bytes():
    """Derive a 32-byte wrapping KEK from PII_ENCRYPTION_MASTER_KEY (fail-closed in prod/strict)."""
    raw_hex = (os.environ.get('PII_ENCRYPTION_MASTER_KEY') or '').strip()
    if raw_hex:
        if len(raw_hex) != 64:
            raise ValidationError(
                'PII_ENCRYPTION_MASTER_KEY must be exactly 64 hexadecimal characters (256-bit key).'
            )
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError as exc:
            raise ValidationError('PII_ENCRYPTION_MASTER_KEY contains invalid hexadecimal characters.') from exc
        if not any(b != 0 for b in raw):
            raise ValidationError('PII_ENCRYPTION_MASTER_KEY must not be all-zero.')
        return hashlib.sha256(b'polo-local-kek-wrap-v2:' + raw).digest()

    if _is_strict_kek_environment():
        raise ValidationError(
            'Fail-closed KEK violation: PII_ENCRYPTION_MASTER_KEY must be explicitly configured '
            'in production, staging, air-gapped, silo, or RLS-enforced deployments.'
        )
    # Isolated non-production standalone dev/demo fallback (NEVER mixes POLO_S2S_SECRET).
    return hashlib.sha256(b'polo-local-kek-dev-only-v2:standalone-nonprod').digest()


def _wrap_dek_local(raw_dek, aad_bytes):
    """Wrap 32-byte DEK using AES-256-GCM (cryptography lib, bundled in Odoo 18)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    kek = _local_kek_bytes()
    nonce = secrets.token_bytes(12)
    ct_tag = AESGCM(kek).encrypt(nonce, raw_dek, aad_bytes)
    return base64.urlsafe_b64encode(nonce + ct_tag).decode('ascii').rstrip('=')


def _unwrap_dek_local(wrapped_b64, aad_bytes):
    """Unwrap 32-byte DEK using AES-256-GCM."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not wrapped_b64:
        raise ValidationError('Tenant DEK has been shredded or is unavailable.')
    pad = '=' * ((4 - len(wrapped_b64) % 4) % 4)
    blob = base64.urlsafe_b64decode(wrapped_b64 + pad)
    if len(blob) < 28:
        raise ValidationError('Malformed wrapped tenant DEK envelope.')
    kek = _local_kek_bytes()
    return AESGCM(kek).decrypt(blob[:12], blob[12:], aad_bytes)


def _decode_b64url_dek(encoded_str, provider_label):
    """Decode a Base64URL-encoded 32-byte DEK (tolerating omitted padding)."""
    if not encoded_str or not isinstance(encoded_str, str):
        raise ValidationError(f'{provider_label} response did not contain a valid DEK payload.')
    cleaned = encoded_str.strip()
    pad = '=' * ((4 - len(cleaned) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(cleaned + pad)
    except Exception as exc:
        raise ValidationError(f'{provider_label} returned malformed base64url DEK material.') from exc
    if len(raw) != 32:
        raise ValidationError(f'{provider_label} unwrapped DEK length must be 32 bytes (got {len(raw)}).')
    return raw


def _decode_b64_dek(encoded_str, provider_label):
    """Decode a standard Base64-encoded 32-byte DEK."""
    if not encoded_str or not isinstance(encoded_str, str):
        raise ValidationError(f'{provider_label} response did not contain a valid plaintext DEK.')
    try:
        raw = base64.b64decode(encoded_str.strip(), validate=True)
    except Exception as exc:
        raise ValidationError(f'{provider_label} returned malformed base64 DEK material.') from exc
    if len(raw) != 32:
        raise ValidationError(f'{provider_label} unwrapped DEK length must be 32 bytes (got {len(raw)}).')
    return raw


def _kms_http_json_request(
    url,
    method='POST',
    headers=None,
    payload=None,
    raw_body=None,
    env=None,
    timeout=_KMS_HTTP_TIMEOUT_SECONDS,
    provider_label='External KMS',
    allow_internal_services=False,
):
    """Execute an egress-checked, no-redirect stdlib HTTP JSON request to an external KMS/HSM endpoint."""
    allowed, reason = is_url_allowed_by_egress_policy(
        url,
        env=env,
        allow_internal_services=allow_internal_services or is_airgapped_mode(env),
        extra_allowed_hosts_env='POLO_KMS_ALLOWED_HOSTS',
    )
    if not allowed:
        raise ValidationError(f'{provider_label} outbound URL blocked by egress policy: {reason}')

    req_headers = dict(headers or {})
    req_headers.setdefault('User-Agent', 'PoloPreSales-KMS/18.0')
    if raw_body is None:
        raw_body = json.dumps(payload if payload is not None else {}, separators=(',', ':')).encode('utf-8')
        req_headers.setdefault('Content-Type', 'application/json')

    req = urllib.request.Request(url, data=raw_body, headers=req_headers, method=method.upper())
    opener = urllib.request.build_opener(NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, 'status', None) or resp.getcode()
            resp_bytes = resp.read()
    except ValidationError:
        raise
    except urllib.error.HTTPError as exc:
        err_snippet = ''
        try:
            err_snippet = exc.read(512).decode('utf-8', errors='replace').strip()
        except Exception:
            err_snippet = str(exc.reason or '')
        raise ValidationError(
            f'{provider_label} returned HTTP {exc.code}: {err_snippet or exc.reason}'
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ValidationError(f'{provider_label} endpoint unreachable: {exc}') from exc

    if status < 200 or status >= 300:
        raise ValidationError(f'{provider_label} returned unexpected HTTP status {status}.')

    try:
        parsed = json.loads(resp_bytes.decode('utf-8'))
    except Exception as exc:
        raise ValidationError(f'{provider_label} returned malformed JSON response.') from exc
    if not isinstance(parsed, dict):
        raise ValidationError(f'{provider_label} returned non-object JSON response.')
    return status, parsed


# ---------------------------------------------------------------------------
# 1. HashiCorp Vault Transit Adapter
# ---------------------------------------------------------------------------

def _parse_vault_transit_uri(kek_uri):
    """Parse Vault Transit KEK URI into (base_url, mount_path, key_name).

    Supported forms:
      - https://vault.bank.internal:8200/v1/transit/keys/polo-kek
      - http://127.0.0.1:8200/v1/custom/transit/keys/polo-kek
      - https://vault.bank.internal:8200/v1/transit/polo-kek
      - vault://vault.bank.internal:8200/v1/transit/keys/polo-kek
      - vault://vault.bank.internal:8200/transit/keys/polo-kek
      - vault://vault.bank.internal:8200/transit/polo-kek
      - vault:///v1/transit/keys/polo-kek (uses VAULT_ADDR env var)
    """
    raw = (kek_uri or '').strip()
    if not raw:
        raise ValidationError('kek_uri is required for vault_transit KEK provider.')

    if raw.lower().startswith('vault://'):
        parsed_v = urlparse(raw)
        if parsed_v.netloc:
            base_url = f'https://{parsed_v.netloc}'
        else:
            vault_addr = (os.environ.get('VAULT_ADDR') or '').strip().rstrip('/')
            if not vault_addr:
                raise ValidationError(
                    'VAULT_ADDR environment variable is required when vault_transit kek_uri omits host.'
                )
            base_url = vault_addr
        path = parsed_v.path or ''
    else:
        parsed = urlparse(raw)
        if parsed.scheme not in ('http', 'https') or not parsed.netloc:
            raise ValidationError(
                'vault_transit kek_uri must be a valid http(s):// or vault:// URL '
                '(e.g. https://vault.bank.internal:8200/v1/transit/keys/polo-kek).'
            )
        base_url = f'{parsed.scheme}://{parsed.netloc}'
        path = parsed.path or ''

    segments = [seg for seg in path.split('/') if seg]
    if segments and segments[0] == 'v1':
        segments = segments[1:]

    if len(segments) < 2:
        raise ValidationError(
            'vault_transit kek_uri must include transit mount and key name '
            '(e.g. /v1/transit/keys/<key_name>).'
        )

    for seg in segments:
        if seg in ('.', '..') or not _VAULT_SEGMENT_RE.match(seg):
            raise ValidationError(f"Invalid path segment '{seg}' in vault_transit kek_uri.")

    if len(segments) >= 3 and segments[-2] in ('keys', 'encrypt', 'decrypt'):
        mount = '/'.join(segments[:-2])
        key_name = segments[-1]
    else:
        mount = '/'.join(segments[:-1])
        key_name = segments[-1]

    if not mount or not key_name:
        raise ValidationError('vault_transit kek_uri must specify both mount and key name.')
    return base_url.rstrip('/'), mount, key_name


def _vault_headers():
    token = (os.environ.get('VAULT_TOKEN') or '').strip()
    if not token:
        raise ValidationError(
            'Fail-closed KMS error: VAULT_TOKEN environment variable is required for vault_transit.'
        )
    headers = {
        'Content-Type': 'application/json',
        'X-Vault-Token': token,
    }
    ns = (os.environ.get('VAULT_NAMESPACE') or '').strip()
    if ns:
        headers['X-Vault-Namespace'] = ns
    return headers


def _wrap_dek_vault_transit(raw_dek, aad_bytes, kek_uri, env=None):
    base_url, mount, key_name = _parse_vault_transit_uri(kek_uri)
    url = f'{base_url}/v1/{mount}/encrypt/{key_name}'
    _assert_kms_host_allowed(url, 'vault_transit', env=env)
    headers = _vault_headers()
    payload = {
        'plaintext': base64.b64encode(raw_dek).decode('ascii'),
        'context': base64.b64encode(aad_bytes).decode('ascii'),
    }
    _, resp = _kms_http_json_request(
        url,
        method='POST',
        headers=headers,
        payload=payload,
        env=env,
        provider_label='Vault Transit',
        allow_internal_services=True,
    )
    data = resp.get('data') or {}
    ciphertext = data.get('ciphertext') if isinstance(data, dict) else None
    if not isinstance(ciphertext, str) or not ciphertext.startswith('vault:'):
        raise ValidationError('Vault Transit encrypt response missing valid vault: ciphertext.')
    return ciphertext


def _unwrap_dek_vault_transit(wrapped_dek, aad_bytes, kek_uri, env=None):
    if not isinstance(wrapped_dek, str) or not wrapped_dek.startswith('vault:'):
        raise ValidationError('Wrapped DEK is not a valid Vault Transit ciphertext (expected vault:vN:...).')
    base_url, mount, key_name = _parse_vault_transit_uri(kek_uri)
    url = f'{base_url}/v1/{mount}/decrypt/{key_name}'
    _assert_kms_host_allowed(url, 'vault_transit', env=env)
    headers = _vault_headers()
    payload = {
        'ciphertext': wrapped_dek,
        'context': base64.b64encode(aad_bytes).decode('ascii'),
    }
    _, resp = _kms_http_json_request(
        url,
        method='POST',
        headers=headers,
        payload=payload,
        env=env,
        provider_label='Vault Transit',
        allow_internal_services=True,
    )
    data = resp.get('data') or {}
    pt_b64 = data.get('plaintext') if isinstance(data, dict) else None
    return _decode_b64_dek(pt_b64, 'Vault Transit')


# ---------------------------------------------------------------------------
# 2. AWS KMS Adapter with Pure-Python AWS Signature Version 4 (AWS4-HMAC-SHA256)
# ---------------------------------------------------------------------------

def _aws_sigv4_host_header(parsed):
    hostname = parsed.hostname or ''
    if ':' in hostname and not hostname.startswith('['):
        hostname = f'[{hostname}]'
    port = parsed.port
    if port is None:
        return hostname
    if (parsed.scheme == 'https' and port == 443) or (parsed.scheme == 'http' and port == 80):
        return hostname
    return f'{hostname}:{port}'


def _sign_aws_sigv4(
    method,
    url,
    headers,
    body_bytes,
    access_key,
    secret_key,
    region,
    service='kms',
    amz_datetime=None,
    session_token=None,
):
    """Pure-Python AWS Signature Version 4 (AWS4-HMAC-SHA256) request signer (zero boto3)."""
    dt = amz_datetime if amz_datetime is not None else datetime.now(timezone.utc)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    amz_date = dt.strftime('%Y%m%dT%H%M%SZ')
    date_stamp = dt.strftime('%Y%m%d')

    parsed = urlparse(url)
    host_header = _aws_sigv4_host_header(parsed)
    raw_path = parsed.path or '/'
    canonical_uri = '/'.join(quote(seg, safe='-_.~') for seg in raw_path.split('/'))
    if not canonical_uri.startswith('/'):
        canonical_uri = '/' + canonical_uri

    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    query_pairs.sort(key=lambda kv: (kv[0], kv[1]))
    canonical_querystring = '&'.join(
        f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in query_pairs
    )

    body_bytes = body_bytes if isinstance(body_bytes, bytes) else (body_bytes or '').encode('utf-8')
    payload_hash = hashlib.sha256(body_bytes).hexdigest()

    out_headers = dict(headers or {})
    out_headers['Host'] = host_header
    out_headers['X-Amz-Date'] = amz_date
    if session_token:
        out_headers['X-Amz-Security-Token'] = session_token

    norm_map = {}
    for k, v in out_headers.items():
        lk = str(k).strip().lower()
        lv = re.sub(r'\s+', ' ', str(v).strip())
        norm_map[lk] = lv

    sorted_keys = sorted(norm_map.keys())
    canonical_headers = ''.join(f'{k}:{norm_map[k]}\n' for k in sorted_keys)
    signed_headers = ';'.join(sorted_keys)

    canonical_request = '\n'.join([
        method.upper(),
        canonical_uri,
        canonical_querystring,
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    credential_scope = f'{date_stamp}/{region}/{service}/aws4_request'
    string_to_sign = '\n'.join([
        'AWS4-HMAC-SHA256',
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode('utf-8')).hexdigest(),
    ])

    k_date = hmac.new(
        ('AWS4' + secret_key).encode('utf-8'),
        date_stamp.encode('utf-8'),
        hashlib.sha256,
    ).digest()
    k_region = hmac.new(k_date, region.encode('utf-8'), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode('utf-8'), hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b'aws4_request', hashlib.sha256).digest()
    signature = hmac.new(k_signing, string_to_sign.encode('utf-8'), hashlib.sha256).hexdigest()

    out_headers['Authorization'] = (
        f'AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, '
        f'SignedHeaders={signed_headers}, Signature={signature}'
    )
    return out_headers


def _resolve_aws_kms_config(kek_uri):
    key_id = (kek_uri or '').strip()
    if not key_id:
        raise ValidationError('kek_uri (AWS KMS Key ARN/ID/Alias) is required for aws_kms KEK provider.')

    region = (os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION') or '').strip().lower()
    if key_id.startswith('arn:'):
        parts = key_id.split(':')
        if len(parts) < 6 or not parts[3].strip():
            raise ValidationError('Fail-closed KMS error: malformed AWS KMS Key ARN.')
        region = parts[3].strip().lower()
    if not region:
        raise ValidationError(
            'Fail-closed KMS error: AWS_REGION (or region in KMS Key ARN) is required for aws_kms.'
        )
    if not _AWS_REGION_RE.match(region):
        raise ValidationError(
            f'Fail-closed KMS error: invalid AWS region "{region}" in KMS configuration or ARN.'
        )

    access_key = (os.environ.get('AWS_ACCESS_KEY_ID') or '').strip()
    secret_key = (os.environ.get('AWS_SECRET_ACCESS_KEY') or '').strip()
    session_token = (os.environ.get('AWS_SESSION_TOKEN') or '').strip() or None
    if not access_key or not secret_key:
        raise ValidationError(
            'Fail-closed KMS error: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are required for aws_kms.'
        )

    endpoint_url = (os.environ.get('AWS_KMS_ENDPOINT_URL') or '').strip()
    if not endpoint_url:
        endpoint_url = f'https://kms.{region}.amazonaws.com/'
        parsed_ep = urlparse(endpoint_url)
        if parsed_ep.hostname != f'kms.{region}.amazonaws.com':
            raise ValidationError('Fail-closed KMS error: resolved AWS KMS endpoint hostname mismatch.')
    _assert_kms_host_allowed(endpoint_url, 'aws_kms')
    return endpoint_url, region, access_key, secret_key, session_token, key_id


def _wrap_dek_aws_kms(raw_dek, aad_bytes, kek_uri, env=None):
    endpoint_url, region, access_key, secret_key, session_token, key_id = _resolve_aws_kms_config(kek_uri)
    body_obj = {
        'KeyId': key_id,
        'Plaintext': base64.b64encode(raw_dek).decode('ascii'),
        'EncryptionContext': {
            'aad': base64.b64encode(aad_bytes).decode('ascii'),
        },
    }
    body_bytes = json.dumps(body_obj, separators=(',', ':'), sort_keys=True).encode('utf-8')
    signed_headers = _sign_aws_sigv4(
        method='POST',
        url=endpoint_url,
        headers={
            'Content-Type': 'application/x-amz-json-1.1',
            'X-Amz-Target': 'TrentService.Encrypt',
        },
        body_bytes=body_bytes,
        access_key=access_key,
        secret_key=secret_key,
        region=region,
        service='kms',
        session_token=session_token,
    )
    _, resp = _kms_http_json_request(
        endpoint_url,
        method='POST',
        headers=signed_headers,
        raw_body=body_bytes,
        env=env,
        provider_label='AWS KMS',
    )
    blob = resp.get('CiphertextBlob')
    if not isinstance(blob, str) or not blob.strip():
        raise ValidationError('AWS KMS Encrypt response missing CiphertextBlob.')
    return blob.strip()


def _unwrap_dek_aws_kms(wrapped_dek, aad_bytes, kek_uri, env=None):
    if not isinstance(wrapped_dek, str) or not wrapped_dek.strip():
        raise ValidationError('AWS KMS wrapped DEK CiphertextBlob is missing.')
    endpoint_url, region, access_key, secret_key, session_token, key_id = _resolve_aws_kms_config(kek_uri)
    body_obj = {
        'KeyId': key_id,
        'CiphertextBlob': wrapped_dek.strip(),
        'EncryptionContext': {
            'aad': base64.b64encode(aad_bytes).decode('ascii'),
        },
    }
    body_bytes = json.dumps(body_obj, separators=(',', ':'), sort_keys=True).encode('utf-8')
    signed_headers = _sign_aws_sigv4(
        method='POST',
        url=endpoint_url,
        headers={
            'Content-Type': 'application/x-amz-json-1.1',
            'X-Amz-Target': 'TrentService.Decrypt',
        },
        body_bytes=body_bytes,
        access_key=access_key,
        secret_key=secret_key,
        region=region,
        service='kms',
        session_token=session_token,
    )
    _, resp = _kms_http_json_request(
        endpoint_url,
        method='POST',
        headers=signed_headers,
        raw_body=body_bytes,
        env=env,
        provider_label='AWS KMS',
    )
    return _decode_b64_dek(resp.get('Plaintext'), 'AWS KMS')


# ---------------------------------------------------------------------------
# 3. Azure Key Vault REST API Adapter
# ---------------------------------------------------------------------------

def _resolve_azure_kv_config(kek_uri, env=None):
    raw = (kek_uri or '').strip().rstrip('/')
    if not raw:
        raise ValidationError('kek_uri is required for azure_kv KEK provider.')
    parsed = urlparse(raw)
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        raise ValidationError(
            'azure_kv kek_uri must be a valid HTTP(S) Key Vault key URL '
            '(e.g. https://<vault>.vault.azure.net/keys/<name>/<version>).'
        )
    _assert_kms_host_allowed(raw, 'azure_kv', env=env)
    token = (os.environ.get('AZURE_KV_ACCESS_TOKEN') or '').strip()
    if not token:
        raise ValidationError(
            'Fail-closed KMS error: AZURE_KV_ACCESS_TOKEN environment variable is required for azure_kv.'
        )
    return raw, token


def _wrap_dek_azure_kv(raw_dek, aad_bytes, kek_uri, env=None):
    base_key_url, token = _resolve_azure_kv_config(kek_uri, env=env)
    url = f'{base_key_url}/wrapkey?api-version=7.4'
    payload = {
        'alg': 'RSA-OAEP-256',
        'value': base64.urlsafe_b64encode(raw_dek).decode('ascii').rstrip('='),
    }
    _, resp = _kms_http_json_request(
        url,
        method='POST',
        headers={
            'Content-Type': 'application/json',
            'Authorization': f'Bearer {token}',
        },
        payload=payload,
        env=env,
        provider_label='Azure Key Vault',
    )
    wrapped = resp.get('value')
    if not isinstance(wrapped, str) or not wrapped.strip():
        raise ValidationError('Azure Key Vault wrapkey response missing value.')
    return wrapped.strip()


def _unwrap_dek_azure_kv(wrapped_dek, aad_bytes, kek_uri, env=None):
    if not isinstance(wrapped_dek, str) or not wrapped_dek.strip():
        raise ValidationError('Azure Key Vault wrapped DEK value is missing.')
    base_key_url, token = _resolve_azure_kv_config(kek_uri, env=env)
    url = f'{base_key_url}/unwrapkey?api-version=7.4'
    payload = {
        'alg': 'RSA-OAEP-256',
        'value': wrapped_dek.strip(),
    }
    _, resp = _kms_http_json_request(
        url,
        method='POST',
        headers={
            'Content-Type': 'application/json',
            'Authorization': f'Bearer {token}',
        },
        payload=payload,
        env=env,
        provider_label='Azure Key Vault',
    )
    return _decode_b64url_dek(resp.get('value'), 'Azure Key Vault')


# ---------------------------------------------------------------------------
# 4. On-Prem PKCS#11 HSM / polo-engine S2S-HMAC KMS Proxy Adapter
# ---------------------------------------------------------------------------

def _resolve_pkcs11_hsm_config(kek_uri, env=None):
    from ..controllers.internal_api import is_valid_s2s_secret

    raw = (kek_uri or '').strip().rstrip('/')
    if not raw:
        raise ValidationError('kek_uri is required for pkcs11_hsm KEK provider.')
    parsed = urlparse(raw)
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        raise ValidationError(
            'pkcs11_hsm kek_uri must be a valid HTTP(S) HSM bridge / polo-engine base URL.'
        )
    for suffix in ('/v1/crypto/wrap-dek', '/v1/crypto/unwrap-dek'):
        if raw.endswith(suffix):
            raw = raw[:-len(suffix)]
            break
    _assert_kms_host_allowed(raw, 'pkcs11_hsm', env=env)

    secret = (os.environ.get('POLO_S2S_SECRET') or '').strip()
    if not secret and env is not None:
        secret = (env['ir.config_parameter'].sudo().get_param('polo.s2s_secret', default='') or '').strip()
    if not is_valid_s2s_secret(secret):
        raise ValidationError(
            'Fail-closed KMS error: valid POLO_S2S_SECRET (>=32 chars) is required for pkcs11_hsm S2S bridge.'
        )
    return raw.rstrip('/'), secret


def _wrap_dek_pkcs11_hsm(raw_dek, aad_bytes, kek_uri, tenant_id, kid, env=None):
    from ..controllers.internal_api import sign_s2s_request

    base_url, secret = _resolve_pkcs11_hsm_config(kek_uri, env=env)
    url = f'{base_url}/v1/crypto/wrap-dek'
    path = urlparse(url).path or '/v1/crypto/wrap-dek'
    body_obj = {
        'tenant_id': str(tenant_id),
        'kid': str(kid),
        'dek_b64': base64.urlsafe_b64encode(raw_dek).decode('ascii').rstrip('='),
    }
    body_bytes = json.dumps(body_obj, separators=(',', ':'), sort_keys=True).encode('utf-8')
    ts = int(time.time())
    sig = sign_s2s_request(secret, ts, 'POST', path, body_bytes)
    _, resp = _kms_http_json_request(
        url,
        method='POST',
        headers={
            'Content-Type': 'application/json',
            'X-Polo-S2S-Timestamp': str(ts),
            'X-Polo-S2S-Signature': sig,
        },
        raw_body=body_bytes,
        env=env,
        provider_label='PKCS#11 HSM Proxy',
        allow_internal_services=True,
    )
    wrapped = resp.get('wrapped_dek')
    if not isinstance(wrapped, str) or not wrapped.strip():
        raise ValidationError('PKCS#11 HSM Proxy wrap-dek response missing wrapped_dek.')
    return wrapped.strip()


def _unwrap_dek_pkcs11_hsm(wrapped_dek, aad_bytes, kek_uri, tenant_id, kid, env=None):
    from ..controllers.internal_api import sign_s2s_request

    if not isinstance(wrapped_dek, str) or not wrapped_dek.strip():
        raise ValidationError('PKCS#11 HSM wrapped DEK envelope is missing.')
    base_url, secret = _resolve_pkcs11_hsm_config(kek_uri, env=env)
    url = f'{base_url}/v1/crypto/unwrap-dek'
    path = urlparse(url).path or '/v1/crypto/unwrap-dek'
    body_obj = {
        'wrapped_dek': wrapped_dek.strip(),
        'tenant_id': str(tenant_id),
    }
    body_bytes = json.dumps(body_obj, separators=(',', ':'), sort_keys=True).encode('utf-8')
    ts = int(time.time())
    sig = sign_s2s_request(secret, ts, 'POST', path, body_bytes)
    _, resp = _kms_http_json_request(
        url,
        method='POST',
        headers={
            'Content-Type': 'application/json',
            'X-Polo-S2S-Timestamp': str(ts),
            'X-Polo-S2S-Signature': sig,
        },
        raw_body=body_bytes,
        env=env,
        provider_label='PKCS#11 HSM Proxy',
        allow_internal_services=True,
    )
    return _decode_b64url_dek(resp.get('dek_b64'), 'PKCS#11 HSM Proxy')


# ---------------------------------------------------------------------------
# Fail-Closed Provider Dispatchers (NEVER fall back to local_kek!)
# ---------------------------------------------------------------------------

def _wrap_dek_for_provider(provider, raw_dek, aad_bytes, kek_uri=None, tenant_id=None, kid=None, env=None):
    prov = (provider or 'local_kek').strip()
    if prov not in _VALID_KEK_PROVIDERS:
        raise ValidationError(f"Unsupported KEK provider: '{prov}'.")
    if prov == 'local_kek':
        return _wrap_dek_local(raw_dek, aad_bytes)
    if prov == 'vault_transit':
        return _wrap_dek_vault_transit(raw_dek, aad_bytes, kek_uri, env=env)
    if prov == 'aws_kms':
        return _wrap_dek_aws_kms(raw_dek, aad_bytes, kek_uri, env=env)
    if prov == 'azure_kv':
        return _wrap_dek_azure_kv(raw_dek, aad_bytes, kek_uri, env=env)
    if prov == 'pkcs11_hsm':
        return _wrap_dek_pkcs11_hsm(raw_dek, aad_bytes, kek_uri, tenant_id=tenant_id, kid=kid, env=env)
    raise ValidationError(f"Unsupported KEK provider: '{prov}'.")


def _unwrap_dek_for_provider(provider, wrapped_dek, aad_bytes, kek_uri=None, tenant_id=None, kid=None, env=None):
    prov = (provider or 'local_kek').strip()
    if prov not in _VALID_KEK_PROVIDERS:
        raise ValidationError(f"Unsupported KEK provider: '{prov}'.")
    if prov == 'local_kek':
        return _unwrap_dek_local(wrapped_dek, aad_bytes)
    if prov == 'vault_transit':
        return _unwrap_dek_vault_transit(wrapped_dek, aad_bytes, kek_uri, env=env)
    if prov == 'aws_kms':
        return _unwrap_dek_aws_kms(wrapped_dek, aad_bytes, kek_uri, env=env)
    if prov == 'azure_kv':
        return _unwrap_dek_azure_kv(wrapped_dek, aad_bytes, kek_uri, env=env)
    if prov == 'pkcs11_hsm':
        return _unwrap_dek_pkcs11_hsm(wrapped_dek, aad_bytes, kek_uri, tenant_id=tenant_id, kid=kid, env=env)
    raise ValidationError(f"Unsupported KEK provider: '{prov}'.")


class PoloTenantKey(models.Model):
    _name = 'polo.tenant.key'
    _description = 'Polo Per-Tenant BYOK DEK Envelope Metadata (Rotation & Crypto-Shredding)'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'company_id asc, key_version desc, id desc'

    kid = fields.Char(
        string='Key ID (kid)',
        size=64,
        required=True,
        readonly=True,
        index=True,
        copy=False,
    )
    key_version = fields.Integer(
        string='Key Version',
        required=True,
        readonly=True,
        default=1,
    )
    kek_provider = fields.Selection(
        selection=[
            ('local_kek', 'Local KEK (AES-256-GCM)'),
            ('vault_transit', 'HashiCorp Vault Transit'),
            ('aws_kms', 'AWS KMS BYOK'),
            ('azure_kv', 'Azure Key Vault BYOK'),
            ('pkcs11_hsm', 'On-Prem PKCS#11 HSM'),
        ],
        string='KEK Provider',
        required=True,
        default='local_kek',
    )
    kek_uri = fields.Char(string='External KEK URI / ARN')
    wrapped_dek_b64 = fields.Text(
        string='Wrapped Tenant DEK (Base64URL / KMS Ciphertext)',
        groups='polo_core.group_polo_admin',
    )
    dek_fingerprint = fields.Char(
        string='DEK SHA-256 Fingerprint',
        size=16,
        readonly=True,
        help='Truncated non-sensitive SHA-256 digest of wrapped envelope for verification.',
    )
    state = fields.Selection(
        selection=[
            ('active', 'Active'),
            ('rotated', 'Rotated (Decrypt-Only)'),
            ('shredded', 'Crypto-Shredded (Irreversible)'),
        ],
        string='Key State',
        required=True,
        default='active',
        index=True,
    )
    rotated_at = fields.Datetime(string='Rotated At (UTC)', readonly=True)
    shredded_at = fields.Datetime(string='Crypto-Shredded At (UTC)', readonly=True)

    _sql_constraints = [
        (
            'polo_tenant_key_co_ver_uniq',
            'UNIQUE (company_id, key_version)',
            'Tenant key version must be unique per company.',
        ),
        (
            'polo_tenant_key_kid_uniq',
            'UNIQUE (kid)',
            'Tenant Key ID (kid) must be globally unique.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_polo_tenant_key_one_active
                ON polo_tenant_key (company_id)
                WHERE state = 'active';
            """
        )

    def write(self, vals):
        is_internal = self.env.context.get('_polo_tkey_token') is _TENANT_KEY_INTERNAL_TOKEN
        for rec in self:
            if rec.state == 'shredded':
                raise AccessError(
                    f"Crypto-shredded tenant key '{rec.kid}' is permanently destroyed and immutable."
                )
        if not is_internal and any(
            k in vals for k in ('state', 'wrapped_dek_b64', 'kid', 'key_version', 'kek_provider', 'kek_uri')
        ):
            raise AccessError(
                'Tenant key lifecycle transitions must use action_rotate_key() or action_crypto_shred().'
            )
        return super().write(vals)

    def unlink(self):
        raise AccessError(
            'Tenant key metadata records cannot be deleted; use action_crypto_shred() to destroy key material.'
        )

    def serialize_metadata(self):
        """Return non-sensitive metadata for API responses (NEVER exposes wrapped or raw DEK)."""
        self.ensure_one()
        return {
            'id': self.id,
            'legacy_uuid': self.legacy_uuid,
            'company_id': self.company_id.id,
            'kid': self.kid,
            'key_version': self.key_version,
            'kek_provider': self.kek_provider,
            'kek_uri': self.kek_uri or None,
            'dek_fingerprint': self.dek_fingerprint or None,
            'state': self.state,
            'rotated_at': self.rotated_at.isoformat() if self.rotated_at else None,
            'shredded_at': self.shredded_at.isoformat() if self.shredded_at else None,
            'created_at': self.create_date.isoformat() if self.create_date else None,
        }

    @api.model
    def _tenant_uuid(self, company):
        return (company.sudo().legacy_uuid or str(company.id)).strip()

    @api.model
    def _build_aad(self, company, kid):
        tenant_uuid = self._tenant_uuid(company)
        return f'{tenant_uuid}|polo.tenant.key|{kid}'.encode('utf-8')

    @api.model
    def _assert_tenant_admin(self, company):
        if not self.env.su:
            user = assert_human_actor(
                self.env,
                'Tenant encryption key operations require an authenticated human Polo Administrator.',
            )
            if not user.has_group('polo_core.group_polo_admin'):
                raise AccessError('Only Polo Administrators may manage tenant encryption keys.')
            if company not in user.company_ids and company != user.company_id:
                raise AccessError('Cross-tenant encryption key management is strictly prohibited.')

    @api.model
    def ensure_active_key(self, company_id=None, kek_provider='local_kek', kek_uri=None):
        """Return active tenant DEK record for company, provisioning v1 if absent."""
        company = (
            self.env['res.company'].sudo().browse(int(company_id)).exists()
            if company_id and not isinstance(company_id, models.BaseModel)
            else (company_id or self.env.company)
        )
        if not company:
            raise ValidationError('Company not found for tenant key provisioning.')
        set_rls_company(self.env, company.id)
        existing = self.sudo().search([
            ('company_id', '=', company.id),
            ('state', '=', 'active'),
        ], limit=1)
        if existing:
            return existing
        return self.action_rotate_key(company_id=company.id, kek_provider=kek_provider, kek_uri=kek_uri)

    @api.model
    def action_rotate_key(self, company_id=None, kek_provider='local_kek', kek_uri=None):
        """Generate a new active 256-bit tenant DEK, wrap via configured KEK provider (fail-closed),
        and transition prior active key to 'rotated'."""
        company = (
            self.env['res.company'].sudo().browse(int(company_id)).exists()
            if company_id and not isinstance(company_id, models.BaseModel)
            else (company_id or self.env.company)
        )
        if not company:
            raise ValidationError('Target company not found for key rotation.')
        self._assert_tenant_admin(company)
        set_rls_company(self.env, company.id)

        provider = (kek_provider or 'local_kek').strip()
        clean_uri = (kek_uri or '').strip() or False

        # Lock existing keys for this company before computing next version
        self.env.cr.execute(
            'SELECT id, key_version FROM polo_tenant_key WHERE company_id = %s ORDER BY key_version DESC FOR UPDATE',
            (company.id,),
        )
        rows = self.env.cr.fetchall()
        next_ver = (rows[0][1] if rows else 0) + 1
        now = fields.Datetime.now()

        kid = f't{company.id}-v{next_ver}'
        raw_dek = secrets.token_bytes(32)
        aad = self._build_aad(company, kid)
        tenant_uuid = self._tenant_uuid(company)

        # Wrap BEFORE retiring the prior active key so external KMS failures leave existing key intact!
        wrapped = _wrap_dek_for_provider(
            provider=provider,
            raw_dek=raw_dek,
            aad_bytes=aad,
            kek_uri=clean_uri,
            tenant_id=tenant_uuid,
            kid=kid,
            env=self.env,
        )
        fp = hashlib.sha256(wrapped.encode('utf-8')).hexdigest()[:16]

        prior_active = self.sudo().search([
            ('company_id', '=', company.id),
            ('state', '=', 'active'),
        ])
        if prior_active:
            prior_active.with_context(_polo_tkey_token=_TENANT_KEY_INTERNAL_TOKEN).write({
                'state': 'rotated',
                'rotated_at': now,
            })
            prior_active.flush_recordset(['state', 'rotated_at'])

        new_key = self.sudo().create({
            'company_id': company.id,
            'kid': kid,
            'key_version': next_ver,
            'kek_provider': provider,
            'kek_uri': clean_uri,
            'wrapped_dek_b64': wrapped,
            'dek_fingerprint': fp,
            'state': 'active',
        })
        self.env['polo.audit.log'].sudo().record(
            company_id=company.id,
            actor_user_id=self.env.user.id,
            action='tenant_key.rotated',
            model_name=self._name,
            res_id=new_key.id,
            legacy_uuid=new_key.legacy_uuid,
            payload={
                'kid': kid,
                'key_version': next_ver,
                'kek_provider': new_key.kek_provider,
                'dek_fingerprint': fp,
            },
        )
        return new_key

    def action_crypto_shred(self, reason='GDPR / Tenant Offboarding Crypto-Shred', approval_request_id=None):
        """Irreversibly wipe wrapped DEK material for the target tenant key(s)."""
        now = fields.Datetime.now()
        for rec in self:
            self._assert_tenant_admin(rec.company_id)
            set_rls_company(self.env, rec.company_id.id)

            settings = self.env['polo.org.settings'].sudo().search(
                [('company_id', '=', rec.company_id.id)], limit=1
            )
            if settings and settings.require_dual_control and not self.env.su:
                if not approval_request_id:
                    raise AccessError(
                        '4-Eyes dual control is enabled: an approved polo.approval.request '
                        '(action_type=tenant_key.shred) is required to crypto-shred a tenant key.'
                    )
                req = self.env['polo.approval.request'].browse(int(approval_request_id)).exists()
                if not req:
                    raise ValidationError('Specified 4-Eyes approval request not found.')
                req.consume_for_execution(
                    'tenant_key.shred',
                    rec.company_id.id,
                    expected_payload={'kid': rec.kid},
                )

            self.env.cr.execute(
                'SELECT state FROM polo_tenant_key WHERE id = %s FOR UPDATE',
                (rec.id,),
            )
            row = self.env.cr.fetchone()
            if not row or row[0] == 'shredded':
                continue
            rec.with_context(_polo_tkey_token=_TENANT_KEY_INTERNAL_TOKEN).write({
                'wrapped_dek_b64': False,
                'state': 'shredded',
                'shredded_at': now,
            })
            self.env['polo.audit.log'].sudo().record(
                company_id=rec.company_id.id,
                actor_user_id=self.env.user.id,
                action='tenant_key.crypto_shredded',
                model_name=rec._name,
                res_id=rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={
                    'kid': rec.kid,
                    'key_version': rec.key_version,
                    'reason': (reason or '').strip(),
                },
            )
        return True

    def unwrap_dek_for_runtime(self):
        """Unwrap the 32-byte DEK in memory via the key's exact KEK provider (fail-closed)."""
        self.ensure_one()
        set_rls_company(self.env, self.company_id.id)
        if self.state == 'shredded' or not self.wrapped_dek_b64:
            raise AccessError(f"Tenant key '{self.kid}' has been crypto-shredded.")
        aad = self._build_aad(self.company_id, self.kid)
        tenant_uuid = self._tenant_uuid(self.company_id)
        return _unwrap_dek_for_provider(
            provider=self.kek_provider,
            wrapped_dek=self.wrapped_dek_b64,
            aad_bytes=aad,
            kek_uri=self.kek_uri,
            tenant_id=tenant_uuid,
            kid=self.kid,
            env=self.env,
        )
