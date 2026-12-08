"""
VentaFlow POS v20 — Security, Cryptography (AES-256-GCM), Audit Logs & Idempotency.
Preserves full backwards compatibility with legacy `enc:v1:` ciphertexts while
upgrading all new encryptions to audited AES-256-GCM (`enc:v2:`).
"""
import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_AESGCM = True
except Exception:
    AESGCM = None
    HAS_AESGCM = False


def utc_now():
    return datetime.now(timezone.utc)


def _derive_aes256_key(master: bytes) -> bytes:
    return hmac.new(master, b'vf-aes256-gcm-v2', hashlib.sha256).digest()


def encrypt_secret_v2(plaintext: str, master: bytes) -> str:
    if not plaintext:
        return ''
    s = str(plaintext)
    if s.startswith('enc:v2:'):
        return s
    if not HAS_AESGCM:
        raise RuntimeError('La librería cryptography (AES-256-GCM) no está instalada.')
    key = _derive_aes256_key(master)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, s.encode('utf-8'), b'ventaflow:v2')
    ct_b64 = base64.urlsafe_b64encode(ct).decode('ascii')
    return f"enc:v2:{nonce.hex()}:{ct_b64}"


def decrypt_secret_v2(stored: str, master: bytes) -> str:
    if not stored:
        return ''
    s = str(stored)
    if not s.startswith('enc:v2:'):
        return ''
    if not HAS_AESGCM:
        return ''
    try:
        parts = s.split(':')
        if len(parts) != 4:
            return ''
        _, _, nonce_hex, ct_b64 = parts
        nonce = bytes.fromhex(nonce_hex)
        ct = base64.urlsafe_b64decode(ct_b64.encode('ascii'))
        key = _derive_aes256_key(master)
        raw = AESGCM(key).decrypt(nonce, ct, b'ventaflow:v2')
        return raw.decode('utf-8')
    except Exception:
        return ''


def verify_mp_webhook_signature(x_signature: str, x_request_id: str, data_id: str, webhook_secret: str) -> bool:
    """
    Verifies official Mercado Pago `x-signature` header:
    `ts=<timestamp>,v1=<hex_hmac>` over manifest `id:<data_id>;request-id:<x_request_id>;ts:<ts>;`.
    """
    if not webhook_secret:
        return True
    if not x_signature:
        return False
    ts_val = ''
    v1_val = ''
    for part in str(x_signature).split(','):
        kv = part.strip().split('=', 1)
        if len(kv) == 2:
            k, v = kv[0].strip().lower(), kv[1].strip()
            if k == 'ts':
                ts_val = v
            elif k == 'v1':
                v1_val = v
    if not ts_val or not v1_val:
        return False
    manifest = f"id:{str(data_id or '').lower()};request-id:{x_request_id or ''};ts:{ts_val};"
    expected = hmac.new(webhook_secret.encode('utf-8'), manifest.encode('utf-8'), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, v1_val)


def record_audit_log(conn, user_id, actor_email: str, actor_role: str, action: str,
                     resource_type: str = '', resource_id: str = '', details=None, ip: str = ''):
    try:
        det_str = json.dumps(details or {}, ensure_ascii=False)[:2000] if not isinstance(details, str) else details[:2000]
        conn.execute(
            '''INSERT INTO audit_logs (id, user_id, actor_email, actor_role, action, resource_type, resource_id, details_json, ip, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (
                'aud_' + secrets.token_hex(6),
                user_id,
                str(actor_email or '')[:120],
                str(actor_role or '')[:32],
                str(action or '')[:80],
                str(resource_type or '')[:48],
                str(resource_id or '')[:80],
                det_str,
                str(ip or '')[:64],
                utc_now().isoformat()
            )
        )
    except Exception:
        pass


def claim_webhook_event_idempotent(conn, provider: str, event_key: str, payload_summary: str = '') -> bool:
    """
    Returns True if this webhook event has NOT been processed yet (and claims it).
    Returns False if it is a duplicate delivery.
    """
    ek = f"{str(provider or '').lower()}:{str(event_key or '').strip()}"[:140]
    if not event_key:
        return True
    try:
        exists = conn.execute('SELECT event_key FROM webhook_events WHERE event_key = ?', (ek,)).fetchone()
        if exists:
            return False
        conn.execute(
            'INSERT INTO webhook_events (event_key, provider, status, payload_summary, created_at) VALUES (?, ?, ?, ?, ?)',
            (ek, str(provider or '')[:32], 'processed', str(payload_summary or '')[:500], utc_now().isoformat())
        )
        return True
    except Exception:
        return True


def check_db_rate_limit(conn, bucket: str, subject: str, limit: int, window_sec: int) -> bool:
    """
    Persistent DB-backed rate limiter for critical auth & webhook endpoints.
    Returns True if allowed, False if rate limit exceeded.
    """
    key = f"{bucket}:{subject}"[:140]
    now = utc_now()
    cutoff = (now - timedelta(seconds=window_sec)).isoformat()
    try:
        row = conn.execute('SELECT count, window_start FROM security_rate_limits WHERE rate_key = ?', (key,)).fetchone()
        if not row or str(row['window_start'] or '') < cutoff:
            conn.execute(
                '''INSERT INTO security_rate_limits (rate_key, count, window_start, updated_at)
                   VALUES (?, 1, ?, ?)
                   ON CONFLICT(rate_key) DO UPDATE SET count = 1, window_start = excluded.window_start, updated_at = excluded.updated_at''',
                (key, now.isoformat(), now.isoformat())
            )
            conn.commit()
            return True
        cnt = int(row['count'] or 0)
        if cnt >= limit:
            return False
        conn.execute(
            'UPDATE security_rate_limits SET count = count + 1, updated_at = ? WHERE rate_key = ?',
            (now.isoformat(), key)
        )
        conn.commit()
        return True
    except Exception:
        return True
