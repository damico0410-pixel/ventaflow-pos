import http.server
import socketserver
import os
import sys
import re
import hmac
import math
import json
import gzip
import html as _html_mod
import time
import base64
import sqlite3
import hashlib
import secrets
import smtplib
import threading
import urllib.request
import urllib.error
from collections import defaultdict, deque
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, parse_qs

from vf_core.security import (
    encrypt_secret_v2,
    decrypt_secret_v2,
    verify_mp_webhook_signature,
    record_audit_log,
    claim_webhook_event_idempotent,
    check_db_rate_limit,
)
from vf_core.migrations_v20 import run_v20_migrations
from vf_core.routes_v20 import handle_v20_get, handle_v20_post, handle_v20_delete
from vf_core.store_builder import get_or_init_builder_config

if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'pos_saas.db')
CONFIG_PATH = os.path.join(BASE_DIR, 'config.json')
PORT = int(os.environ.get('PORT', 8080))

SUBSCRIPTION_PRICE = 10000
SUBSCRIPTION_DAYS = 90  # 3 meses
DEFAULT_TRIAL_DAYS = 3  # 3 días de prueba gratis automática al registrarse
MAX_BODY_BYTES = 14_000_000  # Soporta fotos HD 1400px, fotos de empaque y backups completos

DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
IS_POSTGRES = bool(DATABASE_URL)


def detect_db_provider() -> str:
    if not IS_POSTGRES:
        return 'sqlite'
    try:
        host = (urlparse(DATABASE_URL).hostname or '').lower()
    except Exception:
        host = ''
    if 'neon.tech' in host:
        return 'neon_postgres'
    if 'supabase.' in host:
        return 'supabase_postgres'
    if host.startswith('dpg-') or '.render.com' in host or (host and '.' not in host):
        return 'render_postgres'
    return 'external_postgres'

# Lista blanca estricta de archivos estáticos públicos
PUBLIC_STATIC_FILES = {
    '/styles.css': 'text/css; charset=utf-8',
    '/lucide.min.js': 'application/javascript; charset=utf-8',
    '/v20_modules.js': 'application/javascript; charset=utf-8',
    '/index.html': 'text/html; charset=utf-8',
    '/tienda.html': 'text/html; charset=utf-8',
    '/seguimiento.html': 'text/html; charset=utf-8',
    '/admin.html': 'text/html; charset=utf-8',
    '/manifest.json': 'application/manifest+json; charset=utf-8',
    '/sw.js': 'application/javascript; charset=utf-8',
    '/icon.svg': 'image/svg+xml',
    '/robots.txt': 'text/plain; charset=utf-8',
}

MP_SUPPORTED_CURRENCIES = {'ARS', 'BRL', 'CLP', 'COP', 'MXN', 'PEN', 'UYU'}


def sanitize_https_url(val, allow_local=False) -> str:
    s = str(val or '').strip()[:512]
    if not s:
        return ''
    low = s.lower()
    if low.startswith('https://'):
        return s
    if allow_local and (low.startswith('http://localhost') or low.startswith('http://127.0.0.1')):
        return s
    return ''


def sanitize_image_src(val, max_len=3_000_000) -> str:
    s = str(val or '').strip()
    if not s or len(s) > max_len:
        return ''
    low = s.lower()
    if low.startswith('https://'):
        return s[:1024]
    if low.startswith('http://localhost') or low.startswith('http://127.0.0.1'):
        return s[:512] if not IS_POSTGRES else ''
    # Bloquea explícitamente data:image/svg+xml (XSS vía SVG embebido)
    if re.match(r'^data:image/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$', s, re.IGNORECASE):
        return s
    return ''


def is_valid_order_mp_payment(conn, order_row, pdata: dict, payment_id, expected_currency: str = '') -> bool:
    if not order_row or not isinstance(pdata, dict):
        return False
    if pdata.get('status') != 'approved':
        return False
    if str(pdata.get('external_reference') or '') != f"order_{order_row['id']}":
        return False
    p_curr = str(pdata.get('currency_id') or '').upper().strip()
    if expected_currency and p_curr and p_curr != expected_currency.upper().strip():
        return False
    try:
        paid_amt = float(pdata.get('transaction_amount') or 0)
        expected_amt = float(order_row['total'] or 0)
    except Exception:
        return False
    if expected_amt > 0 and (paid_amt + 0.05) < expected_amt:
        return False
    pid_str = str(payment_id or '').strip()
    if pid_str:
        dup = conn.execute('SELECT id FROM orders WHERE (mp_payment_id = ? OR shipping_mp_payment_id = ?) AND id != ?', (pid_str, pid_str, order_row['id'])).fetchone()
        if dup:
            return False
    return True


def is_valid_shipping_mp_payment(conn, order_row, pdata: dict, payment_id, expected_currency: str = '') -> bool:
    if not order_row or not isinstance(pdata, dict):
        return False
    if pdata.get('status') != 'approved':
        return False
    if str(pdata.get('external_reference') or '') != f"ship_{order_row['id']}":
        return False
    p_curr = str(pdata.get('currency_id') or '').upper().strip()
    if expected_currency and p_curr and p_curr != expected_currency.upper().strip():
        return False
    try:
        paid_amt = float(pdata.get('transaction_amount') or 0)
        expected_ship = float(order_row['shipping_cost'] or 0)
    except Exception:
        return False
    if expected_ship > 0 and (paid_amt + 0.05) < expected_ship:
        return False
    pid_str = str(payment_id or '').strip()
    if pid_str:
        dup = conn.execute('SELECT id FROM orders WHERE (shipping_mp_payment_id = ? OR mp_payment_id = ?) AND id != ?', (pid_str, pid_str, order_row['id'])).fetchone()
        if dup:
            return False
    return True


def cleanup_expired_auth_tokens(conn):
    try:
        now_iso = utc_now().isoformat()
        conn.execute('DELETE FROM sessions WHERE expires_at <= ?', (now_iso,))
        conn.execute('DELETE FROM password_resets WHERE expires_at <= ?', (now_iso,))
        conn.commit()
    except Exception:
        if IS_POSTGRES:
            try:
                conn.rollback()
            except Exception:
                pass


def compute_app_build_id():
    h = hashlib.sha1()
    for fn in ('server.py', 'index.html', 'tienda.html', 'seguimiento.html', 'admin.html', 'sw.js'):
        fp = os.path.join(BASE_DIR, fn)
        try:
            st = os.stat(fp)
            h.update(f"{fn}:{st.st_size}:{int(st.st_mtime)}".encode('utf-8'))
        except Exception:
            pass
    return h.hexdigest()[:12]

APP_BUILD_ID = compute_app_build_id()


def utc_now():
    return datetime.now(timezone.utc)


def slugify(text):
    s = (text or '').strip().lower()
    replacements = {'á': 'a', 'é': 'e', 'í': 'i', 'ó': 'o', 'ú': 'u', 'ñ': 'n', 'ü': 'u', 'ç': 'c'}
    for k, v in replacements.items():
        s = s.replace(k, v)
    s = re.sub(r'[^a-z0-9]+', '-', s).strip('-')
    return (s[:48].strip('-')) or ('tienda-' + secrets.token_hex(3))


def append_timeline_event(existing_json, status, title, detail=''):
    try:
        events = json.loads(existing_json or '[]')
        if not isinstance(events, list):
            events = []
    except Exception:
        events = []
    events.append({
        'status': str(status)[:32],
        'title': str(title)[:120],
        'detail': str(detail)[:220],
        'at': utc_now().isoformat()
    })
    return json.dumps(events[-30:], ensure_ascii=False)


# ================= CRIPTOGRAFÍA AUTENTICADA (PBKDF2 + AES-STREAM/HMAC-SHA256) =================

_CACHED_MASTER_KEY = None
_CRYPTO_LOCK = threading.Lock()
_MERCHANT_LOCKS_GUARD = threading.Lock()
_MERCHANT_ORDER_LOCKS = {}


def get_merchant_order_lock(user_id: int) -> threading.Lock:
    uid = int(user_id or 0)
    with _MERCHANT_LOCKS_GUARD:
        lk = _MERCHANT_ORDER_LOCKS.get(uid)
        if lk is None:
            if len(_MERCHANT_ORDER_LOCKS) > 5000:
                _MERCHANT_ORDER_LOCKS.clear()
            lk = threading.Lock()
            _MERCHANT_ORDER_LOCKS[uid] = lk
        return lk


def hash_password(password, salt=None):
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac('sha256', str(password).encode('utf-8'), salt.encode('utf-8'), 150000)
    return f"{salt}${dk.hex()}"


def verify_password(password, stored_hash):
    if not stored_hash or '$' not in stored_hash:
        return False
    try:
        salt, _ = stored_hash.split('$', 1)
        cand_150 = hash_password(str(password), salt)
        if secrets.compare_digest(cand_150, stored_hash):
            return True
        dk_120 = hashlib.pbkdf2_hmac('sha256', str(password).encode('utf-8'), salt.encode('utf-8'), 120000)
        return secrets.compare_digest(f"{salt}${dk_120.hex()}", stored_hash)
    except Exception:
        return False


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(enc_key, nonce + counter.to_bytes(4, 'big'), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def get_master_key(conn=None) -> bytes:
    global _CACHED_MASTER_KEY
    with _CRYPTO_LOCK:
        if _CACHED_MASTER_KEY is not None:
            return _CACHED_MASTER_KEY
        env_secret = os.environ.get('APP_MASTER_SECRET', '').strip()
        if env_secret:
            _CACHED_MASTER_KEY = hashlib.sha256(env_secret.encode('utf-8')).digest()
            return _CACHED_MASTER_KEY

        own = False
        if conn is None:
            try:
                conn = get_db()
                own = True
            except Exception:
                conn = None
        try:
            if conn is not None:
                row = conn.execute("SELECT value FROM platform_settings WHERE key = 'MASTER_KEY_HEX'").fetchone()
                if row and row['value']:
                    _CACHED_MASTER_KEY = bytes.fromhex(row['value'])
                    return _CACHED_MASTER_KEY
                new_hex = secrets.token_hex(32)
                conn.execute(
                    '''INSERT INTO platform_settings (key, value) VALUES ('MASTER_KEY_HEX', ?)
                       ON CONFLICT(key) DO NOTHING''',
                    (new_hex,)
                )
                conn.commit()
                row2 = conn.execute("SELECT value FROM platform_settings WHERE key = 'MASTER_KEY_HEX'").fetchone()
                _CACHED_MASTER_KEY = bytes.fromhex(row2['value'])
                return _CACHED_MASTER_KEY
        except Exception:
            if IS_POSTGRES and conn is not None:
                try:
                    conn.rollback()
                except Exception:
                    pass
        finally:
            if own and conn is not None:
                conn.close()
        if IS_POSTGRES or os.environ.get('RENDER'):
            raise RuntimeError('APP_MASTER_SECRET o MASTER_KEY_HEX no disponible en producción.')
        # Solo entorno efímero local de pruebas sin DB inicializada
        _CACHED_MASTER_KEY = secrets.token_bytes(32)
        return _CACHED_MASTER_KEY


def encrypt_secret(plaintext: str, conn=None) -> str:
    if not plaintext:
        return ''
    s = str(plaintext)
    if s.startswith('enc:v2:'):
        return s
    master = get_master_key(conn)
    return encrypt_secret_v2(s, master)


def decrypt_secret(stored: str, conn=None) -> str:
    if not stored:
        return ''
    s = str(stored)
    if s.startswith('enc:v2:'):
        return decrypt_secret_v2(s, get_master_key(conn))
    if not s.startswith('enc:v1:'):
        return s
    try:
        parts = s.split(':')
        if len(parts) != 5:
            return ''
        _, _, nonce_hex, ct_b64, tag = parts
        master = get_master_key(conn)
        enc_key = hmac.new(master, b'vf-enc-v1', hashlib.sha256).digest()
        mac_key = hmac.new(master, b'vf-mac-v1', hashlib.sha256).digest()
        expected_tag = hmac.new(mac_key, f"enc:v1:{nonce_hex}:{ct_b64}".encode('ascii'), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_tag, tag):
            return ''
        nonce = bytes.fromhex(nonce_hex)
        cipher = base64.urlsafe_b64decode(ct_b64.encode('ascii'))
        stream = _keystream(enc_key, nonce, len(cipher))
        plain = bytes(a ^ b for a, b in zip(cipher, stream))
        return plain.decode('utf-8')
    except Exception:
        return ''


def mask_secret(secret_str: str) -> str:
    if not secret_str:
        return ''
    s = str(secret_str)
    if len(s) <= 8:
        return '••••••••'
    return f"{s[:8]}••••{s[-4:]}"


# ================= ESCUDO ANTI-FUERZA BRUTA & RATE LIMITER EN MEMORIA =================

class SecurityShield:
    def __init__(self):
        self._lock = threading.Lock()
        self._ip_hits = defaultdict(deque)
        self._failed_auth = defaultdict(deque)
        self._lockouts = {}

    def check_rate(self, bucket: str, ip: str, limit: int, window_sec: int = 60) -> bool:
        now = time.monotonic()
        key = f"{bucket}:{ip}"
        with self._lock:
            dq = self._ip_hits[key]
            cutoff = now - window_sec
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            if len(self._ip_hits) > 4000:
                stale_keys = [k for k, v in self._ip_hits.items() if not v or v[-1] < cutoff]
                for sk in stale_keys:
                    del self._ip_hits[sk]
            return True

    def is_locked_out(self, ip: str, identifier: str = '') -> int:
        now = time.monotonic()
        keys = [f"ip:{ip}"]
        if identifier:
            keys.append(f"id:{identifier.lower()[:80]}")
        with self._lock:
            rem = 0
            for k in keys:
                until = self._lockouts.get(k, 0)
                if until > now:
                    rem = max(rem, int(until - now) + 1)
                elif k in self._lockouts:
                    del self._lockouts[k]
            return rem

    def record_auth_failure(self, ip: str, identifier: str = ''):
        now = time.monotonic()
        keys = [f"ip:{ip}"]
        if identifier:
            keys.append(f"id:{identifier.lower()[:80]}")
        with self._lock:
            cutoff = now - 300
            for k in keys:
                dq = self._failed_auth[k]
                while dq and dq[0] < cutoff:
                    dq.popleft()
                dq.append(now)
                if len(dq) >= 6:
                    self._lockouts[k] = now + 300
            if len(self._failed_auth) > 4000:
                stale_fa = [k for k, v in self._failed_auth.items() if not v or v[-1] < cutoff]
                for sk in stale_fa:
                    del self._failed_auth[sk]
            if len(self._lockouts) > 4000:
                stale_lo = [k for k, until in self._lockouts.items() if until <= now]
                for sk in stale_lo:
                    del self._lockouts[sk]

    def clear_auth_failures(self, ip: str, identifier: str = ''):
        with self._lock:
            for k in (f"ip:{ip}", f"id:{identifier.lower()[:80]}"):
                self._failed_auth.pop(k, None)
                self._lockouts.pop(k, None)


SHIELD = SecurityShield()


# ================= POOL DE CONEXIONES POSTGRESQL + SQLITE WRAPPER =================

_PG_POOL = None
_PG_POOL_LOCK = threading.Lock()


def _get_pg_pool():
    global _PG_POOL
    if _PG_POOL is not None:
        return _PG_POOL
    with _PG_POOL_LOCK:
        if _PG_POOL is None:
            import psycopg2
            import psycopg2.pool
            import psycopg2.extras
            _PG_POOL = psycopg2.pool.ThreadedConnectionPool(
                minconn=1,
                maxconn=12,
                dsn=DATABASE_URL,
                cursor_factory=psycopg2.extras.RealDictCursor
            )
        return _PG_POOL


class PgCursorWrapper:
    def __init__(self, cur):
        self._cur = cur
        self.lastrowid = None

    def execute(self, sql, params=()):
        q = sql.replace('?', '%s')
        if 'INSERT OR IGNORE INTO' in q:
            q = q.replace('INSERT OR IGNORE INTO', 'INSERT INTO') + ' ON CONFLICT DO NOTHING'
        want_id = q.lstrip().upper().startswith('INSERT INTO USERS ')
        if want_id and 'RETURNING' not in q.upper():
            q = q.rstrip().rstrip(';') + ' RETURNING id'
        self._cur.execute(q, params)
        if want_id:
            row = self._cur.fetchone()
            if row:
                self.lastrowid = row['id'] if isinstance(row, dict) else row[0]
        return self

    def executescript(self, script):
        pg_sql = script.replace('INTEGER PRIMARY KEY AUTOINCREMENT', 'SERIAL PRIMARY KEY')
        for stmt in pg_sql.split(';'):
            s = stmt.strip()
            if s:
                self._cur.execute(s)

    @property
    def rowcount(self):
        return self._cur.rowcount

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()

    def close(self):
        return self._cur.close()

    def __getattr__(self, name):
        return getattr(self._cur, name)


class PgConnWrapper:
    def __init__(self):
        import psycopg2
        import psycopg2.extras
        self._pool = _get_pg_pool()
        self._from_pool = True
        conn = self._pool.getconn()
        try:
            if conn.closed:
                self._pool.putconn(conn, close=True)
                conn = self._pool.getconn()
            else:
                with conn.cursor() as chk:
                    chk.execute('SELECT 1')
                conn.rollback()
        except Exception:
            try:
                self._pool.putconn(conn, close=True)
            except Exception:
                pass
            conn = psycopg2.connect(DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor)
            self._from_pool = False
        self._conn = conn

    def cursor(self):
        return PgCursorWrapper(self._conn.cursor())

    def execute(self, sql, params=()):
        cur = self.cursor()
        cur.execute(sql, params)
        return cur

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        if self._conn is None:
            return
        try:
            if not self._conn.closed:
                self._conn.rollback()
        except Exception:
            pass
        if self._from_pool and self._pool is not None:
            try:
                self._pool.putconn(self._conn, close=bool(self._conn.closed))
            except Exception:
                try:
                    self._conn.close()
                except Exception:
                    pass
        else:
            try:
                self._conn.close()
            except Exception:
                pass
        self._conn = None


def get_db():
    if IS_POSTGRES:
        return PgConnWrapper()
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA synchronous=NORMAL')
    return conn


def load_config(conn=None):
    cfg = {
        "PLATFORM_MP_ACCESS_TOKEN": os.environ.get("PLATFORM_MP_ACCESS_TOKEN", ""),
        "PLATFORM_MP_PAY_LINK": os.environ.get("PLATFORM_MP_PAY_LINK", ""),
        "PUBLIC_BASE_URL": os.environ.get("PUBLIC_BASE_URL", "") or os.environ.get("RENDER_EXTERNAL_URL", ""),
        "ADMIN_EMAIL": os.environ.get("ADMIN_EMAIL", "admin@comprobantespos.com"),
        "ADMIN_PASSWORD": os.environ.get("ADMIN_PASSWORD", ""),
        "TRIAL_DAYS": str(os.environ.get("TRIAL_DAYS", DEFAULT_TRIAL_DAYS)),
        "SMTP_HOST": os.environ.get("SMTP_HOST", ""),
        "SMTP_PORT": os.environ.get("SMTP_PORT", "587"),
        "SMTP_USER": os.environ.get("SMTP_USER", ""),
        "SMTP_PASS": os.environ.get("SMTP_PASS", ""),
        "GOOGLE_CLIENT_ID": os.environ.get("GOOGLE_CLIENT_ID", ""),
        "ADMIN_TOTP_ENABLED": "0",
        "ADMIN_TOTP_SECRET": "",
        "ADMIN_TOTP_PENDING_SECRET": "",
        "LAST_AUTO_BACKUP_AT": "",
    }
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
                saved = json.load(f)
                for k, v in saved.items():
                    if v is not None and v != "" and k != 'MASTER_KEY_HEX':
                        cfg[k] = v
        except Exception:
            pass

    own_conn = False
    if conn is None:
        try:
            conn = get_db()
            own_conn = True
        except Exception:
            conn = None

    if conn is not None:
        try:
            rows = conn.execute('SELECT key, value FROM platform_settings').fetchall()
            for r in rows:
                k, val = r['key'], r['value']
                if k == 'MASTER_KEY_HEX' or val is None or val == '':
                    continue
                if k in ('PLATFORM_MP_ACCESS_TOKEN', 'SMTP_PASS', 'ADMIN_TOTP_SECRET', 'ADMIN_TOTP_PENDING_SECRET', 'VAPID_PRIVATE_PEM'):
                    cfg[k] = decrypt_secret(val, conn)
                else:
                    cfg[k] = val
        except Exception:
            if IS_POSTGRES:
                try:
                    conn.rollback()
                except Exception:
                    pass
        finally:
            if own_conn:
                conn.close()
    return cfg


def save_config(new_cfg, conn=None):
    own_conn = False
    if conn is None:
        conn = get_db()
        own_conn = True
    try:
        for k, v in new_cfg.items():
            if v is None:
                continue
            val_str = str(v)
            if k in ('PLATFORM_MP_ACCESS_TOKEN', 'SMTP_PASS', 'ADMIN_TOTP_SECRET', 'ADMIN_TOTP_PENDING_SECRET', 'VAPID_PRIVATE_PEM') and val_str:
                val_str = encrypt_secret(val_str, conn)
            conn.execute(
                '''INSERT INTO platform_settings (key, value) VALUES (?, ?)
                   ON CONFLICT(key) DO UPDATE SET value = excluded.value''',
                (str(k), val_str)
            )
        conn.commit()
    finally:
        if own_conn:
            conn.close()


def ensure_unique_slug(conn, desired_slug, exclude_user_id=None):
    base = slugify(desired_slug)
    candidate = base
    counter = 2
    while True:
        if exclude_user_id is not None:
            row = conn.execute(
                'SELECT user_id FROM store_profiles WHERE slug = ? AND user_id != ?',
                (candidate, exclude_user_id)
            ).fetchone()
        else:
            row = conn.execute('SELECT user_id FROM store_profiles WHERE slug = ?', (candidate,)).fetchone()
        if not row:
            return candidate
        candidate = f"{base}-{counter}"
        counter += 1


def restock_order_items(conn, user_id, items_json_str):
    try:
        items = json.loads(items_json_str or '[]')
    except Exception:
        items = []
    for item in items:
        pid_hint = str(item.get('productId') or item.get('product_id') or '').strip()
        pname = (item.get('productName') or '').strip()
        base_name = pname.split(' [')[0].split(' (')[0].strip()
        variant_sel = (item.get('variantName') or '').strip()
        qty = max(1, int(item.get('quantity') or 1))
        prod = None
        if pid_hint:
            prod = conn.execute(
                'SELECT id, stock, variants_json FROM products WHERE user_id = ? AND id = ?',
                (user_id, pid_hint)
            ).fetchone()
        if not prod and base_name:
            prod = conn.execute(
                'SELECT id, stock, variants_json FROM products WHERE user_id = ? AND (lower(name) = ? OR lower(name) = ?)',
                (user_id, pname.lower(), base_name.lower())
            ).fetchone()
        if prod:
            try:
                vlist = json.loads(prod['variants_json'] or '[]')
            except Exception:
                vlist = []
            if vlist and variant_sel:
                matched = False
                for v in vlist:
                    if str(v.get('name', '')).lower() == variant_sel.lower():
                        v['stock'] = int(v.get('stock') or 0) + qty
                        matched = True
                if matched:
                    new_stock = sum(max(0, int(v.get('stock') or 0)) for v in vlist)
                    conn.execute('UPDATE products SET stock = ?, variants_json = ? WHERE id = ?', (new_stock, json.dumps(vlist, ensure_ascii=False), prod['id']))
                    continue
            conn.execute('UPDATE products SET stock = ? WHERE id = ?', (int(prod['stock'] or 0) + qty, prod['id']))


def upsert_customer_record(conn, user_id, cname, cphone, caddr, chandle='', ccp='', ccity='', cprov='', inc_order=True):
    if not cname or cname.strip().lower() == 'cliente':
        return
    cname_clean = cname.strip()[:100]
    existing = conn.execute(
        'SELECT * FROM customers WHERE user_id = ? AND lower(name) = ?',
        (user_id, cname_clean.lower())
    ).fetchone()
    now_iso = utc_now().isoformat()
    if existing:
        new_count = int(existing['orders_count'] if 'orders_count' in existing.keys() and existing['orders_count'] else 1) + (1 if inc_order else 0)
        conn.execute(
            '''UPDATE customers
               SET phone = COALESCE(NULLIF(?, ''), phone),
                   address = COALESCE(NULLIF(?, ''), address),
                   handle = COALESCE(NULLIF(?, ''), handle),
                   postal_code = COALESCE(NULLIF(?, ''), postal_code),
                   city = COALESCE(NULLIF(?, ''), city),
                   province = COALESCE(NULLIF(?, ''), province),
                   orders_count = ?
               WHERE id = ?''',
            (cphone, caddr, chandle, ccp, ccity, cprov, new_count, existing['id'])
        )
    else:
        conn.execute(
            '''INSERT INTO customers (id, user_id, name, phone, address, handle, postal_code, city, province, orders_count, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)''',
            ('cust_' + secrets.token_hex(6), user_id, cname_clean, cphone, caddr, chandle, ccp, ccity, cprov, now_iso)
        )


def init_db():
    conn = get_db()
    c = conn.cursor()
    c.executescript('''
        CREATE TABLE IF NOT EXISTS platform_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            recovery_pin_hash TEXT DEFAULT '',
            role TEXT DEFAULT 'merchant',
            store_name TEXT NOT NULL,
            subscription_status TEXT DEFAULT 'pending',
            subscription_expires_at TEXT,
            is_trial INTEGER DEFAULT 0,
            mp_last_payment_id TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            scope TEXT DEFAULT 'owner',
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS password_resets (
            email TEXT PRIMARY KEY,
            code_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS email_verifications (
            email TEXT PRIMARY KEY,
            code_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            attempts INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS store_profiles (
            user_id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            slug TEXT DEFAULT '',
            store_icon TEXT DEFAULT '🛍️',
            logo_data_url TEXT DEFAULT '',
            receipt_theme TEXT DEFAULT 'coquette',
            app_palette TEXT DEFAULT 'violet',
            custom_color TEXT DEFAULT '#7C3AED',
            business_mode TEXT DEFAULT 'NUEVO PEDIDO PARA DESPACHO',
            phone TEXT DEFAULT '',
            address TEXT DEFAULT '',
            origin_postal_code TEXT DEFAULT '',
            origin_province TEXT DEFAULT '',
            instagram TEXT DEFAULT '',
            website TEXT DEFAULT '',
            country_code TEXT DEFAULT 'AR',
            currency_code TEXT DEFAULT 'ARS',
            currency_symbol TEXT DEFAULT '$',
            tax_label TEXT DEFAULT '',
            tax_rate REAL DEFAULT 0,
            bank_alias TEXT DEFAULT '',
            bank_holder TEXT DEFAULT '',
            external_pay_link TEXT DEFAULT '',
            cash_on_delivery INTEGER DEFAULT 1,
            transfer_discount_pct REAL DEFAULT 0,
            auto_promo_type TEXT DEFAULT 'none',
            auto_promo_pct REAL DEFAULT 0,
            auto_promo_scope TEXT DEFAULT 'cart_lowest',
            coupons_json TEXT DEFAULT '[]',
            shipping_local_rate REAL DEFAULT 0,
            shipping_regional_rate REAL DEFAULT 0,
            shipping_patagonia_rate REAL DEFAULT 0,
            shipping_flat_rate REAL DEFAULT 0,
            shipping_branch_rate REAL DEFAULT 0,
            free_shipping_min REAL DEFAULT 0,
            allow_pickup INTEGER DEFAULT 1,
            next_folio_number INTEGER DEFAULT 1001,
            receipt_footer_message TEXT DEFAULT '¡Muchas gracias por tu compra! 💖 Preparamos tu pedido con mucho cuidado para despacharlo pronto.',
            mp_access_token TEXT DEFAULT '',
            ca_api_user TEXT DEFAULT '',
            ca_api_pass TEXT DEFAULT '',
            ca_agreement TEXT DEFAULT '',
            staff_pin TEXT DEFAULT '',
            voice_accent TEXT DEFAULT 'argentina',
            voice_template TEXT DEFAULT '¡Pago confirmado! {nombre} abonó {monto} por Mercado Pago.',
            voice_enabled INTEGER DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS products (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            price REAL NOT NULL,
            compare_price REAL DEFAULT 0,
            cost_price REAL DEFAULT 0,
            category TEXT DEFAULT 'General',
            subcategory TEXT DEFAULT '',
            categories_json TEXT DEFAULT '[]',
            weight_grams INTEGER DEFAULT 20,
            stock INTEGER DEFAULT 10,
            min_stock INTEGER DEFAULT 3,
            barcode TEXT DEFAULT '',
            sku TEXT DEFAULT '',
            image_url TEXT DEFAULT '',
            gallery_json TEXT DEFAULT '[]',
            wholesale_min_qty INTEGER DEFAULT 0,
            wholesale_price REAL DEFAULT 0,
            wholesale_tiers_json TEXT DEFAULT '[]',
            variants_json TEXT DEFAULT '[]',
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS customers (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            phone TEXT DEFAULT '',
            address TEXT DEFAULT '',
            postal_code TEXT DEFAULT '',
            city TEXT DEFAULT '',
            province TEXT DEFAULT '',
            handle TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            orders_count INTEGER DEFAULT 1,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS orders (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            tracking_code TEXT UNIQUE NOT NULL,
            folio_number TEXT NOT NULL,
            customer_name TEXT NOT NULL,
            customer_phone TEXT DEFAULT '',
            customer_email TEXT DEFAULT '',
            customer_address TEXT DEFAULT '',
            customer_postal_code TEXT DEFAULT '',
            customer_city TEXT DEFAULT '',
            customer_province TEXT DEFAULT '',
            branch_name TEXT DEFAULT '',
            customer_handle TEXT DEFAULT '',
            items_json TEXT NOT NULL,
            subtotal REAL NOT NULL,
            discount_amount REAL DEFAULT 0,
            discount_label TEXT DEFAULT '',
            shipping_cost REAL DEFAULT 0,
            tax_amount REAL DEFAULT 0,
            total REAL NOT NULL,
            total_cost REAL DEFAULT 0,
            net_profit REAL DEFAULT 0,
            payment_status TEXT DEFAULT 'pending',
            payment_method TEXT DEFAULT 'mercadopago',
            mp_payment_id TEXT DEFAULT '',
            mp_payment_link TEXT DEFAULT '',
            transfer_proof_url TEXT DEFAULT '',
            transfer_reference TEXT DEFAULT '',
            delivery_method TEXT DEFAULT 'delivery',
            dispatch_status TEXT DEFAULT 'to_prepare',
            shipping_carrier TEXT DEFAULT '',
            shipping_tracking TEXT DEFAULT '',
            packing_photo_url TEXT DEFAULT '',
            packing_open_photo_url TEXT DEFAULT '',
            pack_checked_count INTEGER DEFAULT 0,
            pack_total_count INTEGER DEFAULT 0,
            branch_arrived_at TEXT DEFAULT '',
            timeline_json TEXT DEFAULT '[]',
            notes TEXT DEFAULT '',
            source TEXT DEFAULT 'pos',
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS expenses (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            category TEXT DEFAULT 'Operativo',
            description TEXT NOT NULL,
            amount REAL NOT NULL,
            expense_date TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS subscription_payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            mp_payment_id TEXT UNIQUE,
            amount REAL NOT NULL,
            status TEXT NOT NULL,
            raw_json TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS push_subscriptions (
            id TEXT PRIMARY KEY,
            user_id INTEGER DEFAULT 0,
            tracking_code TEXT DEFAULT '',
            endpoint TEXT UNIQUE NOT NULL,
            subscription_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS stock_waitlist (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            product_id TEXT NOT NULL,
            product_name TEXT NOT NULL,
            customer_name TEXT DEFAULT '',
            customer_phone TEXT NOT NULL,
            customer_email TEXT DEFAULT '',
            notified INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS abandoned_carts (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            customer_name TEXT DEFAULT '',
            customer_phone TEXT NOT NULL,
            items_json TEXT NOT NULL,
            total REAL DEFAULT 0,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS order_messages (
            id TEXT PRIMARY KEY,
            order_id TEXT NOT NULL,
            user_id INTEGER NOT NULL,
            sender_role TEXT NOT NULL,
            sender_name TEXT DEFAULT '',
            message TEXT NOT NULL,
            read_by_merchant INTEGER DEFAULT 0,
            read_by_buyer INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
    ''')
    conn.commit()

    migrations = [
        "ALTER TABLE users ADD COLUMN recovery_pin_hash TEXT DEFAULT ''",
        "ALTER TABLE users ADD COLUMN is_trial INTEGER DEFAULT 0",
        "ALTER TABLE sessions ADD COLUMN scope TEXT DEFAULT 'owner'",
        "ALTER TABLE products ADD COLUMN cost_price REAL DEFAULT 0",
        "ALTER TABLE products ADD COLUMN description TEXT DEFAULT ''",
        "ALTER TABLE products ADD COLUMN compare_price REAL DEFAULT 0",
        "ALTER TABLE products ADD COLUMN gallery_json TEXT DEFAULT '[]'",
        "ALTER TABLE products ADD COLUMN wholesale_min_qty INTEGER DEFAULT 0",
        "ALTER TABLE products ADD COLUMN wholesale_price REAL DEFAULT 0",
        "ALTER TABLE products ADD COLUMN wholesale_tiers_json TEXT DEFAULT '[]'",
        "ALTER TABLE products ADD COLUMN image_url TEXT DEFAULT ''",
        "ALTER TABLE products ADD COLUMN variants_json TEXT DEFAULT '[]'",
        "ALTER TABLE products ADD COLUMN subcategory TEXT DEFAULT ''",
        "ALTER TABLE products ADD COLUMN categories_json TEXT DEFAULT '[]'",
        "ALTER TABLE products ADD COLUMN weight_grams INTEGER DEFAULT 20",
        "ALTER TABLE store_profiles ADD COLUMN categories_json TEXT DEFAULT '[]'",
        "ALTER TABLE store_profiles ADD COLUMN auto_correo_shipping INTEGER DEFAULT 1",
        "ALTER TABLE store_profiles ADD COLUMN wholesale_rules_json TEXT DEFAULT '[]'",
        "ALTER TABLE customers ADD COLUMN postal_code TEXT DEFAULT ''",
        "ALTER TABLE customers ADD COLUMN email TEXT DEFAULT ''",
        "ALTER TABLE customers ADD COLUMN city TEXT DEFAULT ''",
        "ALTER TABLE customers ADD COLUMN province TEXT DEFAULT ''",
        "ALTER TABLE customers ADD COLUMN orders_count INTEGER DEFAULT 1",
        "ALTER TABLE orders ADD COLUMN total_cost REAL DEFAULT 0",
        "ALTER TABLE orders ADD COLUMN net_profit REAL DEFAULT 0",
        "ALTER TABLE orders ADD COLUMN source TEXT DEFAULT 'pos'",
        "ALTER TABLE orders ADD COLUMN shipping_cost REAL DEFAULT 0",
        "ALTER TABLE orders ADD COLUMN tax_amount REAL DEFAULT 0",
        "ALTER TABLE orders ADD COLUMN payment_method TEXT DEFAULT 'mercadopago'",
        "ALTER TABLE orders ADD COLUMN delivery_method TEXT DEFAULT 'delivery'",
        "ALTER TABLE orders ADD COLUMN customer_postal_code TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN customer_city TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN customer_province TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN branch_name TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN transfer_proof_url TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN transfer_reference TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN timeline_json TEXT DEFAULT '[]'",
        "ALTER TABLE store_profiles ADD COLUMN app_palette TEXT DEFAULT 'violet'",
        "ALTER TABLE store_profiles ADD COLUMN custom_color TEXT DEFAULT '#7C3AED'",
        "ALTER TABLE store_profiles ADD COLUMN business_mode TEXT DEFAULT 'NUEVO PEDIDO PARA DESPACHO'",
        "ALTER TABLE store_profiles ADD COLUMN slug TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN staff_pin TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN country_code TEXT DEFAULT 'AR'",
        "ALTER TABLE store_profiles ADD COLUMN currency_code TEXT DEFAULT 'ARS'",
        "ALTER TABLE store_profiles ADD COLUMN tax_label TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN tax_rate REAL DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN bank_alias TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN bank_holder TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN external_pay_link TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN cash_on_delivery INTEGER DEFAULT 1",
        "ALTER TABLE store_profiles ADD COLUMN shipping_flat_rate REAL DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN shipping_branch_rate REAL DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN free_shipping_min REAL DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN allow_pickup INTEGER DEFAULT 1",
        "ALTER TABLE store_profiles ADD COLUMN origin_postal_code TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN origin_province TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN transfer_discount_pct REAL DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN coupons_json TEXT DEFAULT '[]'",
        "ALTER TABLE store_profiles ADD COLUMN shipping_local_rate REAL DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN shipping_regional_rate REAL DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN shipping_patagonia_rate REAL DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN auto_promo_type TEXT DEFAULT 'none'",
        "ALTER TABLE store_profiles ADD COLUMN auto_promo_pct REAL DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN auto_promo_scope TEXT DEFAULT 'cart_lowest'",
        "ALTER TABLE store_profiles ADD COLUMN wholesale_cart_min_qty INTEGER DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN wholesale_cart_min_amount REAL DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN ca_api_user TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN ca_api_pass TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN ca_agreement TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN customer_email TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN packing_photo_url TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN packing_open_photo_url TEXT DEFAULT ''",
        "ALTER TABLE store_profiles ADD COLUMN unpaid_cancel_hours INTEGER DEFAULT 0",
        "ALTER TABLE orders ADD COLUMN pack_checked_count INTEGER DEFAULT 0",
        "ALTER TABLE orders ADD COLUMN pack_total_count INTEGER DEFAULT 0",
        "ALTER TABLE orders ADD COLUMN branch_arrived_at TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN shipping_payment_status TEXT DEFAULT 'included'",
        "ALTER TABLE orders ADD COLUMN shipping_mp_payment_link TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN shipping_mp_payment_id TEXT DEFAULT ''",
        "ALTER TABLE orders ADD COLUMN dispatch_gate_override INTEGER DEFAULT 0",
        "ALTER TABLE store_profiles ADD COLUMN mp_fee_pct REAL DEFAULT 0",
        "ALTER TABLE products ADD COLUMN bundle_items_json TEXT DEFAULT '[]'",
        "ALTER TABLE users ADD COLUMN email_verified INTEGER DEFAULT 0",
        "ALTER TABLE users ADD COLUMN google_sub TEXT DEFAULT ''",
    ]
    for alter_sql in migrations:
        try:
            c.execute(alter_sql)
            conn.commit()
        except Exception:
            if IS_POSTGRES:
                conn.rollback()

    db_indexes = [
        "CREATE INDEX IF NOT EXISTS idx_orders_user_created ON orders (user_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_orders_tracking ON orders (tracking_code)",
        "CREATE INDEX IF NOT EXISTS idx_products_user_cat ON products (user_id, category)",
        "CREATE INDEX IF NOT EXISTS idx_customers_user_phone ON customers (user_id, phone)",
        "CREATE INDEX IF NOT EXISTS idx_waitlist_user_prod ON stock_waitlist (user_id, product_id)",
        "CREATE INDEX IF NOT EXISTS idx_abandoned_user ON abandoned_carts (user_id, updated_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_order_msgs_order ON order_messages (order_id, created_at ASC)",
        "CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions (token)",
    ]
    for idx_sql in db_indexes:
        try:
            c.execute(idx_sql)
            conn.commit()
        except Exception:
            if IS_POSTGRES:
                conn.rollback()

    run_v20_migrations(conn, is_postgres=IS_POSTGRES)

    try:
        m_flag = c.execute("SELECT value FROM platform_settings WHERE key = 'MIGRATED_WEIGHT_20G'").fetchone()
        if not m_flag:
            c.execute("UPDATE products SET weight_grams = 20 WHERE weight_grams IS NULL OR weight_grams = 500")
            c.execute("INSERT INTO platform_settings (key, value) VALUES ('MIGRATED_WEIGHT_20G', '1')")
            conn.commit()
    except Exception:
        if IS_POSTGRES:
            conn.rollback()

    indexes = [
        "CREATE INDEX IF NOT EXISTS idx_products_user ON products(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_orders_user_created ON orders(user_id, created_at)",
        "CREATE INDEX IF NOT EXISTS idx_orders_tracking ON orders(tracking_code)",
        "CREATE INDEX IF NOT EXISTS idx_customers_user ON customers(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_expenses_user ON expenses(user_id, expense_date)",
        "CREATE INDEX IF NOT EXISTS idx_store_slug ON store_profiles(slug)",
        "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)",
    ]
    for idx_sql in indexes:
        try:
            c.execute(idx_sql)
            conn.commit()
        except Exception:
            if IS_POSTGRES:
                conn.rollback()

    get_master_key(conn)
    plain_tokens = conn.execute(
        "SELECT user_id, mp_access_token FROM store_profiles WHERE mp_access_token IS NOT NULL AND mp_access_token != ''"
    ).fetchall()
    for pt in plain_tokens:
        raw_tok = pt['mp_access_token']
        if raw_tok and not str(raw_tok).startswith('enc:v1:'):
            conn.execute(
                'UPDATE store_profiles SET mp_access_token = ? WHERE user_id = ?',
                (encrypt_secret(raw_tok, conn), pt['user_id'])
            )
    conn.commit()

    missing_slugs = conn.execute("SELECT user_id, name FROM store_profiles WHERE slug IS NULL OR slug = ''").fetchall()
    for row in missing_slugs:
        new_slug = ensure_unique_slug(conn, row['name'], row['user_id'])
        conn.execute('UPDATE store_profiles SET slug = ? WHERE user_id = ?', (new_slug, row['user_id']))
    conn.commit()

    cfg = load_config(conn)
    admin_email = cfg['ADMIN_EMAIL'].strip().lower()
    now_iso = utc_now().isoformat()
    perm_exp_iso = (utc_now() + timedelta(days=3650)).isoformat()

    existing = c.execute('SELECT id, recovery_pin_hash FROM users WHERE email = ?', (admin_email,)).fetchone()
    if not existing:
        init_adm_pw = cfg['ADMIN_PASSWORD'] or secrets.token_urlsafe(12)
        if not cfg['ADMIN_PASSWORD']:
            print(f"[SECURITY] Cuenta admin inicial creada ({admin_email}). Define ADMIN_PASSWORD en Environment o usa clave generada: {init_adm_pw}")
        c.execute(
            '''INSERT INTO users (email, password_hash, recovery_pin_hash, role, store_name, subscription_status, subscription_expires_at, created_at)
               VALUES (?, ?, '', 'admin', 'Admin Central POS', 'active', ?, ?)''',
            (admin_email, hash_password(init_adm_pw), perm_exp_iso, now_iso)
        )
        admin_id = c.lastrowid
        admin_slug = ensure_unique_slug(conn, 'admin-central-pos', admin_id)
        c.execute('INSERT INTO store_profiles (user_id, name, slug) VALUES (?, ?, ?)', (admin_id, 'Admin Central POS', admin_slug))
        conn.commit()
    else:
        c.execute(
            "UPDATE users SET role = 'admin', subscription_status = 'active', is_trial = 0, subscription_expires_at = ? WHERE id = ?",
            (perm_exp_iso, existing['id'])
        )
        if existing['recovery_pin_hash'] and verify_password('0000', existing['recovery_pin_hash']):
            c.execute("UPDATE users SET recovery_pin_hash = '' WHERE id = ?", (existing['id'],))
        env_adm_pw = os.environ.get('ADMIN_PASSWORD', '').strip()
        if env_adm_pw:
            cur_adm = c.execute('SELECT password_hash FROM users WHERE id = ?', (existing['id'],)).fetchone()
            if cur_adm and not verify_password(env_adm_pw, cur_adm['password_hash']):
                c.execute('UPDATE users SET password_hash = ? WHERE id = ?', (hash_password(env_adm_pw), existing['id']))
        conn.commit()

    # Cuentas Full permanentes garantizadas (nunca sobrescriben clave ni datos si ya existen; sin claves expuestas en código)
    courtesy_init_pw = os.environ.get('COURTESY_INIT_PASSWORD', '').strip()
    permanent_courtesy_accounts = [
        ('hermana1@ventaflow.app', 'Boutique Hermana 1', 'boutique-hermana-1', True),
        ('hermana2@ventaflow.app', 'Tienda Hermana 2', 'tienda-hermana-2', False),
    ]
    for p_email, p_store, p_slug_base, seed_samples in permanent_courtesy_accounts:
        row_u = c.execute('SELECT id, mp_last_payment_id FROM users WHERE email = ?', (p_email,)).fetchone()
        if not row_u:
            p_pw = courtesy_init_pw or secrets.token_urlsafe(12)
            pid_tag = f"courtesy_{secrets.token_hex(4)}"
            c.execute(
                '''INSERT INTO users (email, password_hash, recovery_pin_hash, role, store_name, subscription_status, subscription_expires_at, is_trial, mp_last_payment_id, created_at)
                   VALUES (?, ?, '', 'merchant', ?, 'active', ?, 0, ?, ?)''',
                (p_email, hash_password(p_pw), p_store, perm_exp_iso, pid_tag, now_iso)
            )
            uid_new = c.lastrowid
            slug_new = ensure_unique_slug(conn, p_slug_base, uid_new)
            coupons_init = json.dumps([{'code': 'HOLA10', 'pct': 10, 'active': True}]) if seed_samples else '[]'
            c.execute(
                '''INSERT INTO store_profiles (user_id, name, slug, shipping_flat_rate, shipping_branch_rate, free_shipping_min, transfer_discount_pct, coupons_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                (uid_new, p_store, slug_new, 6500 if seed_samples else 0, 4200 if seed_samples else 0, 40000 if seed_samples else 0, 10 if seed_samples else 0, coupons_init)
            )
            c.execute(
                '''INSERT OR IGNORE INTO subscription_payments (user_id, mp_payment_id, amount, status, raw_json, created_at)
                   VALUES (?, ?, 0.0, 'approved', ?, ?)''',
                (uid_new, pid_tag, json.dumps({'permanent_courtesy': True, 'days': 3650}), now_iso)
            )
            if seed_samples:
                samples = [
                    ("Crema Hidratante Facial Glow", "Fórmula ligera con ácido hialurónico y vitamina E. Hidratación profunda 24 hs.", 12500, 15500, 6800, "Cuidado Facial", 14, 3, "77910001"),
                    ("Serum Vitamina C Iluminador 30ml", "Concentrado antioxidante iluminador con gotero dosificador.", 11200, 13900, 5900, "Cuidado Facial", 10, 3, "77910004"),
                    ("Set Skincare Routine Rosas", "Limpiador + Tónico + Bruma hidratante para uso diario.", 22900, 26900, 12000, "Skincare", 8, 2, "77910006"),
                    ("Buzo Oversize Lila Soft", "Algodón peinado frisado premium, corte cómodo.", 28500, 32900, 15000, "Indumentaria", 6, 2, "77910007"),
                ]
                for s_name, s_desc, s_price, s_comp, s_cost, s_cat, s_st, s_min, s_bar in samples:
                    c.execute(
                        '''INSERT INTO products (id, user_id, name, description, price, compare_price, cost_price, category, stock, min_stock, barcode, sku, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        ('prod_' + secrets.token_hex(6), uid_new, s_name, s_desc, s_price, s_comp, s_cost, s_cat, s_st, s_min, s_bar, s_bar, now_iso)
                    )
            conn.commit()
        else:
            uid_ex = row_u['id']
            cur_pid = str(row_u['mp_last_payment_id'] or '')
            new_pid = cur_pid if cur_pid.startswith('courtesy_') else f"courtesy_{secrets.token_hex(4)}"
            c.execute(
                "UPDATE users SET subscription_status = 'active', is_trial = 0, subscription_expires_at = ?, mp_last_payment_id = ? WHERE id = ?",
                (perm_exp_iso, new_pid, uid_ex)
            )
            conn.commit()

    # Limpieza automática de cuentas internas de auditoría técnica (@ventaflow.internal)
    try:
        junk_rows = c.execute("SELECT id FROM users WHERE email LIKE ? AND role != 'admin'", ('%@ventaflow.internal',)).fetchall()
        for jr in junk_rows:
            jid = jr['id']
            for tbl in ('sessions', 'products', 'customers', 'orders', 'expenses', 'subscription_payments', 'store_profiles'):
                c.execute(f'DELETE FROM {tbl} WHERE user_id = ?', (jid,))
            c.execute('DELETE FROM users WHERE id = ?', (jid,))
        if junk_rows:
            conn.commit()
    except Exception:
        if IS_POSTGRES:
            conn.rollback()

    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
                legacy = json.load(f)
            save_config(legacy, conn)
            os.remove(CONFIG_PATH)
        except Exception:
            pass

    cleanup_expired_auth_tokens(conn)
    conn.close()


def sanitize_profile_for_client(profile_row, conn=None, is_staff=False):
    if not profile_row:
        return {}
    d = dict(profile_row)
    raw_mp = decrypt_secret(d.get('mp_access_token') or '', conn)
    d['mp_connected'] = bool(raw_mp)
    d['mp_token_masked'] = mask_secret(raw_mp) if not is_staff else ''
    d['mp_access_token'] = ''
    raw_ca = decrypt_secret(d.get('ca_api_pass') or '', conn)
    d['ca_connected'] = bool(d.get('ca_api_user') and raw_ca)
    d['ca_pass_masked'] = mask_secret(raw_ca) if not is_staff else ''
    d['ca_api_pass'] = ''
    if is_staff:
        d['staff_pin'] = ''
        d['ca_api_user'] = ''
        d['ca_agreement'] = ''
    return d


def compute_promo_discount(ptype: str, ppct: float, pscope: str, items_list, subtotal: float, label_prefix: str = 'Promo'):
    ptype = str(ptype or 'none').strip().lower()
    pscope = str(pscope or 'cart_lowest').strip().lower()
    if pscope not in ('cart_lowest', 'same_product'):
        pscope = 'cart_lowest'
    ppct = float(ppct or 0)
    if subtotal <= 0 or ptype == 'none':
        return 0.0, ''

    def _item_group_key(it):
        pid = str(it.get('productId') or it.get('product_id') or it.get('id') or '').strip()
        if pid:
            return pid
        # Fallback: strip variant suffix " (Tono ...)" so different tones of same product group together
        raw_name = str(it.get('name') or '').strip()
        return re.sub(r'\s*\([^)]*\)\s*$', '', raw_name).strip().lower() or raw_name.lower()

    if ptype in ('2x1', '3x2'):
        group_n = 2 if ptype == '2x1' else 3
        disc = 0.0
        if pscope == 'same_product':
            groups = {}
            for it in (items_list or []):
                q = max(0, int(it.get('quantity') or 0))
                up = max(0.0, float(it.get('unitPrice') or it.get('price') or 0))
                if q > 0 and up > 0:
                    groups.setdefault(_item_group_key(it), []).extend([up] * min(q, 500))
            for prices in groups.values():
                free_cnt = len(prices) // group_n
                if free_cnt > 0:
                    prices.sort()
                    disc += sum(prices[:free_cnt])
        else:
            unit_prices = []
            for it in (items_list or []):
                q = max(0, int(it.get('quantity') or 0))
                up = max(0.0, float(it.get('unitPrice') or it.get('price') or 0))
                if q > 0 and up > 0:
                    unit_prices.extend([up] * min(q, 500))
            free_cnt = len(unit_prices) // group_n
            if free_cnt > 0:
                unit_prices.sort()
                disc = sum(unit_prices[:free_cnt])
        disc = round(disc, 2)
        if disc <= 0:
            return 0.0, ''
        scope_txt = 'mismo prod.' if pscope == 'same_product' else 'menor valor'
        return disc, f"{label_prefix} {ptype.upper()} ({scope_txt})"

    if ptype == 'second_unit_pct' and 0 < ppct <= 100:
        disc = 0.0
        if pscope == 'same_product':
            groups = {}
            for it in (items_list or []):
                q = max(0, int(it.get('quantity') or 0))
                up = max(0.0, float(it.get('unitPrice') or it.get('price') or 0))
                if q > 0 and up > 0:
                    groups.setdefault(_item_group_key(it), []).extend([up] * min(q, 500))
            for prices in groups.values():
                pairs = len(prices) // 2
                if pairs > 0:
                    prices.sort()
                    disc += sum(prices[:pairs]) * (ppct / 100.0)
        else:
            unit_prices = []
            for it in (items_list or []):
                q = max(0, int(it.get('quantity') or 0))
                up = max(0.0, float(it.get('unitPrice') or it.get('price') or 0))
                if q > 0 and up > 0:
                    unit_prices.extend([up] * min(q, 500))
            pairs = len(unit_prices) // 2
            if pairs > 0:
                unit_prices.sort()
                disc = sum(unit_prices[:pairs]) * (ppct / 100.0)
        disc = round(disc, 2)
        if disc <= 0:
            return 0.0, ''
        lbl_pct = int(ppct) if ppct.is_integer() else ppct
        scope_txt = 'mismo prod./tonos' if pscope == 'same_product' else 'menor valor'
        return disc, f"{label_prefix} 2ª Unid. -{lbl_pct}% ({scope_txt})"

    if ptype == 'pct' and 0 < ppct <= 90:
        disc = round(subtotal * (ppct / 100.0), 2)
        lbl_pct = int(ppct) if ppct.is_integer() else ppct
        return disc, f"{label_prefix} (-{lbl_pct}%)"
    return 0.0, ''


def compute_auto_store_promo(profile_row, items_list, subtotal: float):
    if not profile_row or subtotal <= 0:
        return 0.0, ''
    keys = profile_row.keys()
    ptype = str(profile_row['auto_promo_type'] or 'none').strip().lower() if 'auto_promo_type' in keys else 'none'
    ppct = float(profile_row['auto_promo_pct'] or 0) if 'auto_promo_pct' in keys else 0.0
    pscope = str(profile_row['auto_promo_scope'] or 'cart_lowest').strip().lower() if 'auto_promo_scope' in keys else 'cart_lowest'
    return compute_promo_discount(ptype, ppct, pscope, items_list, subtotal, label_prefix='Promo Tienda')


def resolve_mp_currency(profile_row):
    code = ((profile_row['currency_code'] if profile_row and 'currency_code' in profile_row.keys() else '') or 'ARS').upper().strip()
    return code if code in MP_SUPPORTED_CURRENCIES else 'ARS'


def extract_ar_cp_number(cp_str: str) -> int:
    m = re.search(r'(\d{4})', str(cp_str or ''))
    return int(m.group(1)) if m else 0


_CA_RATE_CACHE = {}

CA_AUTO_TARIFFS = {
    'local':     {'delivery': 6850.0,  'branch': 4950.0, 'label': 'Zona Local / AMBA',          'days': '1 a 3 días hábiles'},
    'regional':  {'delivery': 8450.0,  'branch': 6250.0, 'label': 'Zona Regional Centro/Cuyo',  'days': '2 a 4 días hábiles'},
    'national':  {'delivery': 9850.0,  'branch': 7450.0, 'label': 'Envío Nacional Interior',    'days': '3 a 6 días hábiles'},
    'patagonia': {'delivery': 11400.0, 'branch': 8900.0, 'label': 'Zona Patagonia / Sur',       'days': '4 a 7 días hábiles'},
}


def classify_ar_shipping_zone(profile_row, dest_province: str = '', dest_cp: str = '') -> str:
    keys = profile_row.keys() if profile_row else []
    cp_num = extract_ar_cp_number(dest_cp)
    orig_cp_num = extract_ar_cp_number(profile_row['origin_postal_code'] or '') if ('origin_postal_code' in keys) else 0
    prov_norm = slugify(dest_province).replace('-', ' ') if dest_province else ''
    orig_norm = slugify(profile_row['origin_province'] or '').replace('-', ' ') if ('origin_province' in keys and (profile_row['origin_province'] or '')) else ''

    caba_gba = {'caba', 'capital federal', 'ciudad autonoma de buenos aires', 'amba', 'gba'}
    patagonia_set = {'neuquen', 'rio negro', 'chubut', 'santa cruz', 'tierra del fuego', 'patagonia', 'ushuaia', 'bariloche'}
    regional_set = caba_gba | {'buenos aires', 'cordoba', 'santa fe', 'entre rios', 'la pampa', 'mendoza', 'san luis'}

    if cp_num >= 1000:
        if 8000 <= cp_num <= 9499:
            return 'patagonia'
        if orig_cp_num and abs(cp_num - orig_cp_num) < 200:
            return 'local'
        if 1000 <= cp_num <= 1999:
            if not orig_cp_num or 1000 <= orig_cp_num <= 1999 or not orig_norm or orig_norm in (caba_gba | {'buenos aires'}):
                return 'local'
            return 'regional'
        if (2000 <= cp_num <= 3599) or (5000 <= cp_num <= 5999) or (6300 <= cp_num <= 6399) or (7000 <= cp_num <= 7999):
            return 'regional'
        return 'national'

    if not prov_norm:
        return 'national'
    if prov_norm in patagonia_set:
        return 'patagonia'
    if orig_norm and (prov_norm == orig_norm or (prov_norm in caba_gba and orig_norm in (caba_gba | {'buenos aires'}))):
        return 'local'
    if not orig_norm and prov_norm in caba_gba:
        return 'local'
    if prov_norm in regional_set:
        return 'regional'
    return 'national'


def fetch_micorreo_live_rate(profile_row, conn, delivery_method: str, dest_cp: str, total_weight_grams: int = 500):
    keys = profile_row.keys() if profile_row else []
    ca_u = (profile_row['ca_api_user'] or '').strip() if 'ca_api_user' in keys else ''
    ca_p = decrypt_secret(profile_row['ca_api_pass'], conn) if ('ca_api_pass' in keys and profile_row['ca_api_pass']) else ''
    ca_agr = (profile_row['ca_agreement'] or '').strip() if 'ca_agreement' in keys else ''
    orig_cp = str(extract_ar_cp_number(profile_row['origin_postal_code'] or '') or '') if 'origin_postal_code' in keys else ''
    d_cp = str(extract_ar_cp_number(dest_cp) or '')
    if not (ca_u and ca_p and ca_agr and orig_cp and d_cp):
        return None
    dtype = 'S' if delivery_method == 'branch' else 'D'
    w_clamped = max(100, min(25000, int(total_weight_grams or 500)))
    ckey = f"{ca_u}:{orig_cp}:{d_cp}:{dtype}:{w_clamped // 500}"
    now_t = time.time()
    cached = _CA_RATE_CACHE.get(ckey)
    if cached and (now_t - cached['at']) < 900:
        return cached['rate']
    try:
        cred_b64 = base64.b64encode(f"{ca_u}:{ca_p}".encode('utf-8')).decode('ascii')
        t_req = urllib.request.Request(
            'https://api.correoargentino.com.ar/micorreo/v1/token',
            data=b'',
            headers={'Authorization': f'Basic {cred_b64}', 'User-Agent': 'VentaFlow-Logistics/14.0'},
            method='POST'
        )
        with urllib.request.urlopen(t_req, timeout=8) as t_rs:
            jwt_tok = json.loads(t_rs.read().decode('utf-8')).get('token', '')
        if not jwt_tok:
            return None
        payload = json.dumps({
            'customerId': ca_agr,
            'postalCodeOrigin': orig_cp,
            'postalCodeDestination': d_cp,
            'deliveredType': dtype,
            'dimensions': {'weight': w_clamped, 'height': 10, 'width': 20, 'length': 25}
        }).encode('utf-8')
        r_req = urllib.request.Request(
            'https://api.correoargentino.com.ar/micorreo/v1/rates',
            data=payload,
            headers={'Authorization': f'Bearer {jwt_tok}', 'Content-Type': 'application/json', 'User-Agent': 'VentaFlow-Logistics/14.0'},
            method='POST'
        )
        with urllib.request.urlopen(r_req, timeout=8) as r_rs:
            rdata = json.loads(r_rs.read().decode('utf-8'))
        rates = rdata.get('rates') if isinstance(rdata, dict) else []
        if rates and isinstance(rates, list):
            best = min(rates, key=lambda x: float(x.get('price') or 999999999))
            price_v = round(float(best.get('price') or 0), 2)
            if price_v > 0:
                res_obj = {
                    'cost': price_v,
                    'service_label': f"Correo Argentino {best.get('productName') or ('Sucursal' if dtype == 'S' else 'a Domicilio')}",
                    'estimated_days': f"{best.get('deliveryTimeMin') or 2} a {best.get('deliveryTimeMax') or 5} días hábiles",
                    'source': 'micorreo_live'
                }
                _CA_RATE_CACHE[ckey] = {'at': now_t, 'rate': res_obj}
                return res_obj
    except Exception:
        pass
    return None


def _ca_weight_multiplier(weight_grams: int) -> float:
    w = max(1, int(weight_grams or 20))
    if w <= 1000:
        return 1.0
    if w <= 2000:
        return 1.20
    if w <= 5000:
        return 1.55
    if w <= 10000:
        return 2.10
    return 2.80


def quote_correo_argentino_shipping(profile_row, conn, delivery_method: str, dest_province: str = '', dest_cp: str = '', net_merch: float = 0.0, total_weight_grams: int = 20) -> dict:
    w_g = max(1, min(50000, int(total_weight_grams or 20)))
    if delivery_method == 'pickup':
        return {'cost': 0.0, 'free_shipping': True, 'zone_label': 'Retiro en Local', 'service_label': 'Retiro en Punto de Entrega', 'source': 'pickup', 'estimated_days': 'Inmediato', 'weight_grams': w_g}
    keys = profile_row.keys() if profile_row else []
    free_min = max(0.0, float(profile_row['free_shipping_min'] or 0)) if 'free_shipping_min' in keys else 0.0
    zone = classify_ar_shipping_zone(profile_row, dest_province, dest_cp)
    zmeta = CA_AUTO_TARIFFS.get(zone, CA_AUTO_TARIFFS['national'])
    srv_lbl = 'Correo Argentino a Sucursal' if delivery_method == 'branch' else 'Correo Argentino a Domicilio'

    if free_min > 0 and net_merch >= free_min:
        return {'cost': 0.0, 'free_shipping': True, 'zone_label': zmeta['label'], 'service_label': srv_lbl, 'source': 'free_shipping_threshold', 'estimated_days': zmeta['days'], 'weight_grams': w_g}

    live_rate = fetch_micorreo_live_rate(profile_row, conn, delivery_method, dest_cp, w_g)
    if live_rate:
        return {
            'cost': live_rate['cost'],
            'free_shipping': False,
            'zone_label': zmeta['label'],
            'service_label': live_rate['service_label'],
            'source': 'micorreo_live',
            'estimated_days': live_rate['estimated_days'],
            'weight_grams': w_g
        }

    custom_cost = compute_zone_shipping_rate(profile_row, delivery_method, dest_province, dest_cp)
    if custom_cost > 0:
        return {'cost': custom_cost, 'free_shipping': False, 'zone_label': zmeta['label'], 'service_label': srv_lbl, 'source': 'store_zone_rates', 'estimated_days': zmeta['days'], 'weight_grams': w_g}

    auto_ca = True if ('auto_correo_shipping' not in keys or profile_row['auto_correo_shipping'] is None) else bool(profile_row['auto_correo_shipping'])
    if auto_ca and (extract_ar_cp_number(dest_cp) >= 1000 or (dest_province or '').strip()):
        base_cost = zmeta['branch'] if delivery_method == 'branch' else zmeta['delivery']
        mult = _ca_weight_multiplier(w_g)
        auto_cost = round(base_cost * mult, 2)
        return {'cost': auto_cost, 'free_shipping': False, 'zone_label': zmeta['label'], 'service_label': srv_lbl, 'source': 'correo_argentino_auto', 'estimated_days': zmeta['days'], 'weight_grams': w_g}

    return {'cost': 0.0, 'free_shipping': True, 'zone_label': zmeta['label'], 'service_label': srv_lbl, 'source': 'free_default', 'estimated_days': zmeta['days'], 'weight_grams': w_g}


def compute_zone_shipping_rate(profile_row, delivery_method: str, dest_province: str = '', dest_cp: str = '') -> float:
    if delivery_method == 'pickup':
        return 0.0
    if delivery_method == 'branch':
        return max(0.0, float(profile_row['shipping_branch_rate'] or 0))
    flat = max(0.0, float(profile_row['shipping_flat_rate'] or 0))
    keys = profile_row.keys()
    local_r = max(0.0, float(profile_row['shipping_local_rate'] or 0)) if 'shipping_local_rate' in keys else 0.0
    reg_r = max(0.0, float(profile_row['shipping_regional_rate'] or 0)) if 'shipping_regional_rate' in keys else 0.0
    pat_r = max(0.0, float(profile_row['shipping_patagonia_rate'] or 0)) if 'shipping_patagonia_rate' in keys else 0.0
    if local_r <= 0 and reg_r <= 0 and pat_r <= 0:
        return flat

    cp_num = extract_ar_cp_number(dest_cp)
    orig_cp_num = extract_ar_cp_number(profile_row['origin_postal_code'] or '') if 'origin_postal_code' in keys else 0
    prov_norm = slugify(dest_province).replace('-', ' ') if dest_province else ''
    orig_norm = slugify(profile_row['origin_province'] or '').replace('-', ' ') if (profile_row['origin_province'] or '') else ''

    caba_gba = {'caba', 'capital federal', 'ciudad autonoma de buenos aires', 'amba', 'gba'}
    patagonia_set = {'neuquen', 'rio negro', 'chubut', 'santa cruz', 'tierra del fuego', 'patagonia', 'ushuaia', 'bariloche'}
    regional_set = caba_gba | {'buenos aires', 'cordoba', 'santa fe', 'entre rios', 'la pampa', 'mendoza', 'san luis'}

    # 1. Clasificación automática por Código Postal Argentino (1000-9499)
    if cp_num >= 1000:
        if 8000 <= cp_num <= 9499 and pat_r > 0:
            return pat_r
        if 1000 <= cp_num <= 1999:
            if local_r > 0 and (not orig_cp_num or 1000 <= orig_cp_num <= 1999 or not orig_norm or orig_norm in (caba_gba | {'buenos aires'})):
                return local_r
            if reg_r > 0:
                return reg_r
        if orig_cp_num and abs(cp_num - orig_cp_num) < 200 and local_r > 0:
            return local_r
        if ((2000 <= cp_num <= 3599) or (5000 <= cp_num <= 5999) or (6300 <= cp_num <= 6399) or (7000 <= cp_num <= 7999)) and reg_r > 0:
            return reg_r

    # 2. Clasificación por Provincia
    if not prov_norm:
        return flat
    if pat_r > 0 and prov_norm in patagonia_set:
        return pat_r
    if local_r > 0:
        if orig_norm and (prov_norm == orig_norm or (prov_norm in caba_gba and orig_norm in (caba_gba | {'buenos aires'}))):
            return local_r
        if not orig_norm and prov_norm in caba_gba:
            return local_r
    if reg_r > 0 and prov_norm in regional_set:
        return reg_r
    return flat


def sanitize_product_categories(raw_list, primary_cat='General', primary_sub=''):
    out = []
    seen = set()
    p_cat = (str(primary_cat or '').strip()[:60]) or 'General'
    p_sub = str(primary_sub or '').strip()[:60]
    first_key = f"{p_cat.lower()}|{p_sub.lower()}"
    seen.add(first_key)
    out.append({'category': p_cat, 'subcategory': p_sub})
    if isinstance(raw_list, list):
        for item in raw_list[:8]:
            if isinstance(item, str):
                c_nm = item.strip()[:60]
                s_nm = ''
            elif isinstance(item, dict):
                c_nm = str(item.get('category') or item.get('name') or '').strip()[:60]
                s_nm = str(item.get('subcategory') or '').strip()[:60]
            else:
                continue
            if not c_nm:
                continue
            k = f"{c_nm.lower()}|{s_nm.lower()}"
            if k not in seen:
                seen.add(k)
                out.append({'category': c_nm, 'subcategory': s_nm})
    return out, out[0]['category'], out[0]['subcategory']


def sanitize_wholesale_tiers(raw_tiers, fallback_min=0, fallback_price=0.0):
    by_qty = {}
    if isinstance(raw_tiers, list):
        for t in raw_tiers[:12]:
            if not isinstance(t, dict):
                continue
            try:
                mq = max(0, int(t.get('min_qty') or 0))
                pr = max(0.0, float(t.get('price') or 0))
            except Exception:
                continue
            if mq >= 1 and pr > 0:
                if mq not in by_qty or pr < by_qty[mq]:
                    by_qty[mq] = round(pr, 2)
    if not by_qty and int(fallback_min or 0) >= 1 and float(fallback_price or 0) > 0:
        by_qty[int(fallback_min)] = round(float(fallback_price), 2)
    tiers = [{'min_qty': k, 'price': by_qty[k]} for k in sorted(by_qty.keys())]
    first_min = tiers[0]['min_qty'] if tiers else max(0, int(fallback_min or 0))
    first_price = tiers[0]['price'] if tiers else max(0.0, float(fallback_price or 0))
    return tiers, first_min, first_price


def resolve_wholesale_unit_price(prod_row, qty: int, cart_wholesale_unlocked: bool = False):
    retail = float(prod_row['price'] or 0)
    keys = prod_row.keys()
    raw_tj = (prod_row['wholesale_tiers_json'] if 'wholesale_tiers_json' in keys else '[]') or '[]'
    try:
        parsed = json.loads(raw_tj)
        if not isinstance(parsed, list):
            parsed = []
    except Exception:
        parsed = []
    w_min = int(prod_row['wholesale_min_qty'] or 0) if 'wholesale_min_qty' in keys else 0
    w_price = float(prod_row['wholesale_price'] or 0) if 'wholesale_price' in keys else 0.0
    tiers, _, _ = sanitize_wholesale_tiers(parsed, w_min, w_price)
    valid_tiers = [t for t in tiers if 0 < t['price'] < retail]
    matched = None
    for t in valid_tiers:
        if qty >= t['min_qty']:
            matched = t
    if matched:
        return matched['price'], matched['min_qty'], False
    if cart_wholesale_unlocked and valid_tiers:
        return valid_tiers[0]['price'], 0, True
    return retail, 0, False


def find_active_coupon(profile_row, raw_code: str):
    code = re.sub(r'[^A-Z0-9\-_]', '', str(raw_code or '').strip().upper())[:24]
    if not code or not profile_row or 'coupons_json' not in profile_row.keys():
        return None
    try:
        coupons = json.loads(profile_row['coupons_json'] or '[]')
    except Exception:
        coupons = []
    valid_types = ('pct', 'free_shipping', 'fixed', '2x1', '3x2', 'second_unit_pct', 'referral')
    for c in coupons:
        if str(c.get('code') or '').strip().upper() == code and c.get('active', True) is not False:
            ctype = str(c.get('type') or 'pct').strip().lower()
            if ctype not in valid_types:
                ctype = 'pct'
            pct = float(c.get('pct') or 0)
            amt = float(c.get('amount') or 0)
            min_amt = round(max(0.0, float(c.get('min_amount') or 0)), 2)
            scope = str(c.get('scope') or 'cart_lowest').strip().lower()
            if scope not in ('cart_lowest', 'same_product'):
                scope = 'cart_lowest'
            ref_name = str(c.get('referrer_name') or '').strip()[:60]
            uses_cnt = max(0, int(c.get('uses_count') or 0))
            max_uses = max(0, int(c.get('max_uses') or 0))
            expires_at = str(c.get('expires_at') or '').strip()[:32]
            one_per_cust = bool(c.get('one_per_customer', False))
            if max_uses > 0 and uses_cnt >= max_uses:
                return None
            if expires_at:
                try:
                    exp_dt = datetime.fromisoformat(expires_at.replace('Z', '+00:00'))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if utc_now() > exp_dt:
                        return None
                except Exception:
                    pass
            base = {'code': code, 'type': ctype, 'pct': 0.0, 'amount': 0.0, 'min_amount': min_amt, 'scope': scope, 'referrer_name': ref_name, 'uses_count': uses_cnt, 'max_uses': max_uses, 'expires_at': expires_at, 'one_per_customer': one_per_cust}
            if ctype in ('free_shipping', '2x1', '3x2'):
                return base
            if ctype == 'fixed' and amt > 0:
                base['amount'] = round(amt, 2)
                return base
            if ctype == 'second_unit_pct' and 0 < pct <= 100:
                base['pct'] = pct
                return base
            if ctype == 'referral' and 0 <= pct <= 90:
                base['pct'] = pct
                return base
            if 0 < pct <= 90:
                base['type'] = 'pct'
                base['pct'] = pct
                return base
    return None


def mp_api_request(method, path, token, payload=None):
    url = f"https://api.mercadopago.com{path}"
    data = json.dumps(payload).encode('utf-8') if payload is not None else None
    headers = {
        'Authorization': f'Bearer {token}',
        'Content-Type': 'application/json',
        'User-Agent': 'VentaFlowPOS-SaaS/5.0'
    }
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, json.loads(resp.read().decode('utf-8'))


def send_smtp_email(cfg, to_email: str, subject: str, plain_body: str) -> bool:
    host = (cfg.get('SMTP_HOST') or '').strip()
    user = (cfg.get('SMTP_USER') or '').strip()
    pw = (cfg.get('SMTP_PASS') or '').strip()
    port = int(cfg.get('SMTP_PORT') or 587)
    if not (host and user and pw and to_email and '@' in to_email):
        return False
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = user
    msg['To'] = to_email.strip()
    msg.set_content(plain_body)
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=12) as server:
            server.login(user, pw)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=12) as server:
            server.starttls()
            server.login(user, pw)
            server.send_message(msg)
    return True


def send_recovery_email(cfg, to_email, code):
    return send_smtp_email(
        cfg,
        to_email,
        f'Código de recuperación VentaFlow POS: {code}',
        f'Hola,\n\nTu código para restablecer tu contraseña en VentaFlow POS es: {code}\n'
        f'Este código vence en 15 minutos.\n\nEquipo VentaFlow POS'
    )


def send_order_confirmation_async(to_email: str, store_name: str, folio: str, tracking_code: str, total_fmt: str, track_url: str):
    if not to_email or '@' not in to_email:
        return

    def _worker():
        try:
            cfg = load_config()
            send_smtp_email(
                cfg,
                to_email,
                f'Pedido {folio} confirmado en {store_name} ({tracking_code})',
                f'¡Hola!\n\nRecibimos tu pedido {folio} en {store_name}.\n'
                f'Código de seguimiento: {tracking_code}\n'
                f'Total: {total_fmt}\n\n'
                f'Sigue el estado de tu envío en vivo aquí:\n{track_url}\n\n'
                f'¡Muchas gracias por tu compra!'
            )
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


# ================= RFC 6238 TOTP (2FA 6 DÍGITOS GOOGLE AUTHENTICATOR) =================

def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')


def compute_totp(secret_b32: str, for_time: int = None) -> str:
    clean = re.sub(r'[^A-Z2-7]', '', str(secret_b32 or '').upper())
    if not clean:
        return ''
    pad = '=' * ((8 - len(clean) % 8) % 8)
    key = base64.b32decode(clean + pad, casefold=True)
    ts = int(time.time() if for_time is None else for_time)
    counter = (ts // 30).to_bytes(8, 'big')
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (int.from_bytes(digest[offset:offset + 4], 'big') & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp(secret_b32: str, code_str: str, window: int = 1) -> bool:
    cand = re.sub(r'\D', '', str(code_str or ''))
    if len(cand) != 6 or not secret_b32:
        return False
    now_ts = int(time.time())
    for step in range(-window, window + 1):
        expected = compute_totp(secret_b32, now_ts + step * 30)
        if expected and hmac.compare_digest(expected, cand):
            return True
    return False


def build_platform_backup_dict(conn):
    users_rows = [dict(r) for r in conn.execute('SELECT * FROM users ORDER BY id ASC').fetchall()]
    prof_rows = []
    for r in conn.execute('SELECT * FROM store_profiles ORDER BY user_id ASC').fetchall():
        d = dict(r)
        d['_mp_plain'] = decrypt_secret(d.get('mp_access_token') or '', conn)
        d['mp_access_token'] = ''
        d['_ca_plain'] = decrypt_secret(d.get('ca_api_pass') or '', conn)
        d['ca_api_pass'] = ''
        prof_rows.append(d)
    cfg = load_config(conn)
    safe_settings = {
        k: cfg.get(k, '')
        for k in ('PLATFORM_MP_ACCESS_TOKEN', 'PLATFORM_MP_PAY_LINK', 'PUBLIC_BASE_URL', 'TRIAL_DAYS', 'SMTP_HOST', 'SMTP_PORT', 'SMTP_USER', 'SMTP_PASS')
        if cfg.get(k)
    }
    return {
        'ok': True,
        'backup_format': 'ventaflow-platform-v8',
        'exported_at': utc_now().isoformat(),
        'db_provider': detect_db_provider(),
        'settings': safe_settings,
        'users': users_rows,
        'store_profiles': prof_rows,
        'products': [dict(r) for r in conn.execute('SELECT * FROM products').fetchall()],
        'customers': [dict(r) for r in conn.execute('SELECT * FROM customers').fetchall()],
        'orders': [dict(r) for r in conn.execute('SELECT * FROM orders').fetchall()],
        'expenses': [dict(r) for r in conn.execute('SELECT * FROM expenses').fetchall()],
        'subscription_payments': [dict(r) for r in conn.execute('SELECT * FROM subscription_payments').fetchall()],
    }


def run_daily_auto_backup():
    bdir = os.path.join(BASE_DIR, 'backups')
    os.makedirs(bdir, exist_ok=True)
    day_tag = utc_now().strftime('%Y-%m-%d')
    out_file = os.path.join(bdir, f'auto_backup_{day_tag}.json')
    conn = get_db()
    try:
        snap = build_platform_backup_dict(conn)
        with open(out_file, 'w', encoding='utf-8') as f:
            json.dump(snap, f, ensure_ascii=False)
        now_iso = utc_now().isoformat()
        save_config({'LAST_AUTO_BACKUP_AT': now_iso}, conn)
        # Conservar últimos 7 respaldos diarios automáticos
        auto_files = sorted(
            [fn for fn in os.listdir(bdir) if fn.startswith('auto_backup_') and fn.endswith('.json')],
            reverse=True
        )
        for old_fn in auto_files[7:]:
            try:
                os.remove(os.path.join(bdir, old_fn))
            except Exception:
                pass
        return out_file
    finally:
        conn.close()


def activate_user_subscription(conn, user_id, payment_id, amount, raw_data, days=SUBSCRIPTION_DAYS):
    user = conn.execute('SELECT id, subscription_status, subscription_expires_at, is_trial FROM users WHERE id = ?', (user_id,)).fetchone()
    if not user:
        return False

    if payment_id:
        already = conn.execute('SELECT id FROM subscription_payments WHERE mp_payment_id = ?', (str(payment_id),)).fetchone()
        if already:
            return True

    now = utc_now()
    base_date = now
    if user['subscription_status'] == 'active' and user['subscription_expires_at'] and not user['is_trial']:
        try:
            current_exp = datetime.fromisoformat(user['subscription_expires_at'])
            if current_exp.tzinfo is None:
                current_exp = current_exp.replace(tzinfo=timezone.utc)
            if current_exp > now:
                base_date = current_exp
        except Exception:
            pass

    new_exp = (base_date + timedelta(days=days)).isoformat()

    conn.execute(
        '''UPDATE users
           SET subscription_status = 'active',
               is_trial = 0,
               subscription_expires_at = ?,
               mp_last_payment_id = ?
           WHERE id = ?''',
        (new_exp, str(payment_id or ''), user_id)
    )
    conn.execute(
        '''INSERT OR IGNORE INTO subscription_payments (user_id, mp_payment_id, amount, status, raw_json, created_at)
           VALUES (?, ?, ?, 'approved', ?, ?)''',
        (user_id, str(payment_id or f'manual_{secrets.token_hex(6)}'), float(amount), json.dumps(raw_data), now.isoformat())
    )
    conn.commit()
    return True


def compute_subscription_info(user_row):
    status = user_row['subscription_status']
    exp_str = user_row['subscription_expires_at']
    is_trial = bool(user_row['is_trial']) if 'is_trial' in user_row.keys() else False
    days_left = 0
    if status == 'active' and exp_str:
        try:
            exp_dt = datetime.fromisoformat(exp_str)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            delta = (exp_dt - utc_now()).total_seconds()
            if delta <= 0:
                status = 'expired'
                days_left = 0
            else:
                days_left = max(1, int(delta // 86400) + (1 if delta % 86400 > 0 else 0))
        except Exception:
            pass
    if user_row['role'] == 'admin':
        status = 'active'
        days_left = 999
        is_trial = False
    return status, days_left, exp_str, is_trial


def send_stage_notification_async(to_email: str, store_name: str, folio: str, tracking_code: str, stage: str, track_url: str, extra_detail: str = ''):
    if not to_email or '@' not in to_email:
        return
    stage_subjects = {
        'packed': f'📦 Tu paquete {folio} ya está empacado en {store_name}',
        'dispatched': f'🚚 ¡En camino! Tu pedido {folio} de {store_name} ya fue despachado',
        'at_branch': f'📍 ¡LLEGÓ A SUCURSAL! Retirá tu paquete {folio} de {store_name}',
        'delivered': f'✅ Pedido {folio} entregado — {store_name}',
    }
    stage_bodies = {
        'packed': f'¡Hola!\n\nTu pedido {folio} ({tracking_code}) ya fue verificado, empacado y fotografiado en {store_name}.\nPuedes ver la foto real de tu paquete y su avance aquí:\n{track_url}\n',
        'dispatched': f'¡Hola!\n\nTu pedido {folio} ({tracking_code}) ya está en camino.\n{extra_detail}\nSigue el viaje en vivo aquí:\n{track_url}\n',
        'at_branch': f'¡ATENCIÓN! Tu paquete {folio} ({tracking_code}) YA ESTÁ EN LA SUCURSAL DE CORREO ARGENTINO LISTO PARA RETIRAR.\n{extra_detail}\nAcércate con tu DNI y el número de guía antes de los 5 días hábiles para evitar que regrese al remitente.\nVer detalles y guía:\n{track_url}\n',
        'delivered': f'¡Hola!\n\nEl correo confirmó la entrega de tu pedido {folio} ({tracking_code}).\n¡Muchas gracias por elegir {store_name}!\n{track_url}\n',
    }
    subj = stage_subjects.get(stage)
    body = stage_bodies.get(stage)
    if not subj or not body:
        return

    def _worker():
        try:
            cfg = load_config()
            send_smtp_email(cfg, to_email, subj, body)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


AR_PROVINCES = [
    ("C", "Ciudad Autónoma de Buenos Aires", ("caba", "capital federal", "ciudad autonoma de buenos aires", "cap fed")),
    ("B", "Buenos Aires", ("buenos aires", "bs as", "bsas", "gba", "amba", "provincia de buenos aires", "pba")),
    ("K", "Catamarca", ("catamarca",)),
    ("H", "Chaco", ("chaco",)),
    ("U", "Chubut", ("chubut",)),
    ("X", "Córdoba", ("cordoba", "cba")),
    ("W", "Corrientes", ("corrientes",)),
    ("E", "Entre Ríos", ("entre rios",)),
    ("P", "Formosa", ("formosa",)),
    ("Y", "Jujuy", ("jujuy",)),
    ("L", "La Pampa", ("la pampa",)),
    ("F", "La Rioja", ("la rioja",)),
    ("M", "Mendoza", ("mendoza", "mza")),
    ("N", "Misiones", ("misiones",)),
    ("Q", "Neuquén", ("neuquen", "nqn")),
    ("R", "Río Negro", ("rio negro", "bariloche")),
    ("A", "Salta", ("salta",)),
    ("J", "San Juan", ("san juan",)),
    ("D", "San Luis", ("san luis",)),
    ("Z", "Santa Cruz", ("santa cruz",)),
    ("S", "Santa Fe", ("santa fe", "rosario")),
    ("G", "Santiago del Estero", ("santiago del estero", "sde")),
    ("V", "Tierra del Fuego", ("tierra del fuego", "ushuaia", "rio grande")),
    ("T", "Tucumán", ("tucuman",)),
]

CA_CURATED_AGENCIES = [
    # CABA (C)
    {"code": "C0001", "name": "Sucursal Correo Argentino Centro (CABA)", "address": "Av. Corrientes 526", "city": "Microcentro", "cp": "1043", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0002", "name": "Sucursal Correo Argentino Tribunales", "address": "Talcahuano 490", "city": "San Nicolás", "cp": "1013", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0005", "name": "Sucursal Correo Argentino Congreso", "address": "Av. Callao 350", "city": "Balvanera", "cp": "1022", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0008", "name": "Sucursal Correo Argentino Once", "address": "Av. Pueyrredón 375", "city": "Balvanera", "cp": "1032", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0011", "name": "Sucursal Correo Argentino Recoleta", "address": "Av. Santa Fe 1844", "city": "Recoleta", "cp": "1123", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0014", "name": "Sucursal Correo Argentino Palermo", "address": "Av. Santa Fe 3120", "city": "Palermo", "cp": "1425", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0019", "name": "Sucursal Correo Argentino Almagro", "address": "Av. Rivadavia 4250", "city": "Almagro", "cp": "1205", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0025", "name": "Sucursal Correo Argentino Belgrano", "address": "Av. Cabildo 1880", "city": "Belgrano", "cp": "1428", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0028", "name": "Sucursal Correo Argentino Villa Urquiza", "address": "Av. Triunvirato 4340", "city": "Villa Urquiza", "cp": "1431", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0030", "name": "Sucursal Correo Argentino Flores", "address": "Av. Rivadavia 6640", "city": "Flores", "cp": "1406", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0035", "name": "Sucursal Correo Argentino Villa Devoto", "address": "Av. San Martín 6850", "city": "Villa Devoto", "cp": "1419", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0040", "name": "Sucursal Correo Argentino Liniers", "address": "Av. Rivadavia 11420", "city": "Liniers", "cp": "1408", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0042", "name": "Sucursal Correo Argentino Caballito", "address": "Av. Rivadavia 5120", "city": "Caballito", "cp": "1424", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    {"code": "C0048", "name": "Sucursal Correo Argentino Barracas", "address": "Av. Montes de Oca 740", "city": "Barracas", "cp": "1270", "province_code": "C", "province": "Ciudad Autónoma de Buenos Aires"},
    # Buenos Aires — GBA & Interior (B)
    {"code": "B1602", "name": "Sucursal Correo Argentino Vicente López", "address": "Av. Maipú 1550", "city": "Vicente López", "cp": "1602", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1642", "name": "Sucursal Correo Argentino San Isidro", "address": "Belgrano 240", "city": "San Isidro", "cp": "1642", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1648", "name": "Sucursal Correo Argentino Tigre", "address": "Av. Cazón 1350", "city": "Tigre", "cp": "1648", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1629", "name": "Sucursal Correo Argentino Pilar", "address": "Rivadavia 660", "city": "Pilar", "cp": "1629", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1625", "name": "Sucursal Correo Argentino Escobar", "address": "Tapia de Cruz 520", "city": "Belén de Escobar", "cp": "1625", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1650", "name": "Sucursal Correo Argentino San Martín", "address": "Belgrano 3540", "city": "San Martín", "cp": "1650", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1663", "name": "Sucursal Correo Argentino San Miguel", "address": "Av. Pte. Perón 1350", "city": "San Miguel", "cp": "1663", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1678", "name": "Sucursal Correo Argentino Caseros", "address": "Av. San Martín 2240", "city": "Caseros", "cp": "1678", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1704", "name": "Sucursal Correo Argentino Ramos Mejía", "address": "Av. de Mayo 260", "city": "Ramos Mejía", "cp": "1704", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1708", "name": "Sucursal Correo Argentino Morón", "address": "Alte. Brown 946", "city": "Morón", "cp": "1708", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1754", "name": "Sucursal Correo Argentino San Justo", "address": "Almafuerte 3171", "city": "San Justo", "cp": "1754", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1722", "name": "Sucursal Correo Argentino Merlo", "address": "Av. Libertador 490", "city": "Merlo", "cp": "1722", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1744", "name": "Sucursal Correo Argentino Moreno", "address": "Av. Bartolomé Mitre 2850", "city": "Moreno", "cp": "1744", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1870", "name": "Sucursal Correo Argentino Avellaneda", "address": "Av. Mitre 630", "city": "Avellaneda", "cp": "1870", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1824", "name": "Sucursal Correo Argentino Lanús", "address": "Av. Hipólito Yrigoyen 4350", "city": "Lanús", "cp": "1824", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1832", "name": "Sucursal Correo Argentino Lomas de Zamora", "address": "Laprida 255", "city": "Lomas de Zamora", "cp": "1832", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1846", "name": "Sucursal Correo Argentino Adrogué", "address": "Esteban Adrogué 1180", "city": "Adrogué", "cp": "1846", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1842", "name": "Sucursal Correo Argentino Monte Grande", "address": "Vicente López 340", "city": "Monte Grande", "cp": "1842", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1878", "name": "Sucursal Correo Argentino Quilmes", "address": "Rivadavia 285", "city": "Quilmes", "cp": "1878", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1884", "name": "Sucursal Correo Argentino Berazategui", "address": "Calle 14 Nº 4650", "city": "Berazategui", "cp": "1884", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1888", "name": "Sucursal Correo Argentino Florencio Varela", "address": "Monteagudo 3120", "city": "Florencio Varela", "cp": "1888", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B1900", "name": "Sucursal Correo Argentino La Plata Centro", "address": "Calle 4 y Av. 51", "city": "La Plata", "cp": "1900", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B2800", "name": "Sucursal Correo Argentino Zárate", "address": "Justa Lima 340", "city": "Zárate", "cp": "2800", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B2804", "name": "Sucursal Correo Argentino Campana", "address": "Av. Rocca 175", "city": "Campana", "cp": "2804", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B2900", "name": "Sucursal Correo Argentino San Nicolás", "address": "Mitre 240", "city": "San Nicolás de los Arroyos", "cp": "2900", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B2700", "name": "Sucursal Correo Argentino Pergamino", "address": "San Nicolás 540", "city": "Pergamino", "cp": "2700", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B6000", "name": "Sucursal Correo Argentino Junín", "address": "Roque Sáenz Peña 160", "city": "Junín", "cp": "6000", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B6700", "name": "Sucursal Correo Argentino Luján", "address": "San Martín 250", "city": "Luján", "cp": "6700", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B7000", "name": "Sucursal Correo Argentino Tandil", "address": "Pinto 650", "city": "Tandil", "cp": "7000", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B7400", "name": "Sucursal Correo Argentino Olavarría", "address": "Vicente López 2850", "city": "Olavarría", "cp": "7400", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B7600", "name": "Sucursal Correo Argentino Mar del Plata", "address": "Av. Pedro Luro 2460", "city": "Mar del Plata", "cp": "7600", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B7630", "name": "Sucursal Correo Argentino Necochea", "address": "Calle 62 Nº 3040", "city": "Necochea", "cp": "7630", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B7500", "name": "Sucursal Correo Argentino Tres Arroyos", "address": "Av. Moreno 190", "city": "Tres Arroyos", "cp": "7500", "province_code": "B", "province": "Buenos Aires"},
    {"code": "B8000", "name": "Sucursal Correo Argentino Bahía Blanca", "address": "Moreno 34", "city": "Bahía Blanca", "cp": "8000", "province_code": "B", "province": "Buenos Aires"},
    # Córdoba (X)
    {"code": "X5000", "name": "Sucursal Correo Argentino Córdoba Central", "address": "Av. Colón 210", "city": "Córdoba", "cp": "5000", "province_code": "X", "province": "Córdoba"},
    {"code": "X5001", "name": "Sucursal Correo Argentino Nueva Córdoba", "address": "Av. Hipólito Yrigoyen 140", "city": "Córdoba", "cp": "5000", "province_code": "X", "province": "Córdoba"},
    {"code": "X5009", "name": "Sucursal Correo Argentino Cerro de las Rosas", "address": "Av. Rafael Núñez 4150", "city": "Córdoba", "cp": "5009", "province_code": "X", "province": "Córdoba"},
    {"code": "X5152", "name": "Sucursal Correo Argentino Villa Carlos Paz", "address": "Av. General Paz 185", "city": "Villa Carlos Paz", "cp": "5152", "province_code": "X", "province": "Córdoba"},
    {"code": "X5800", "name": "Sucursal Correo Argentino Río Cuarto", "address": "General Paz 636", "city": "Río Cuarto", "cp": "5800", "province_code": "X", "province": "Córdoba"},
    {"code": "X5900", "name": "Sucursal Correo Argentino Villa María", "address": "José Ingenieros 260", "city": "Villa María", "cp": "5900", "province_code": "X", "province": "Córdoba"},
    {"code": "X2400", "name": "Sucursal Correo Argentino San Francisco", "address": "Bv. 25 de Mayo 1750", "city": "San Francisco", "cp": "2400", "province_code": "X", "province": "Córdoba"},
    {"code": "X5186", "name": "Sucursal Correo Argentino Alta Gracia", "address": "Belgrano 190", "city": "Alta Gracia", "cp": "5186", "province_code": "X", "province": "Córdoba"},
    # Santa Fe (S)
    {"code": "S2000", "name": "Sucursal Correo Argentino Rosario Central", "address": "Córdoba 721", "city": "Rosario", "cp": "2000", "province_code": "S", "province": "Santa Fe"},
    {"code": "S2001", "name": "Sucursal Correo Argentino Rosario Sur", "address": "Av. San Martín 3240", "city": "Rosario", "cp": "2000", "province_code": "S", "province": "Santa Fe"},
    {"code": "S3000", "name": "Sucursal Correo Argentino Santa Fe Capital", "address": "Av. 27 de Febrero 2331", "city": "Santa Fe", "cp": "3000", "province_code": "S", "province": "Santa Fe"},
    {"code": "S2300", "name": "Sucursal Correo Argentino Rafaela", "address": "Bv. Santa Fe 420", "city": "Rafaela", "cp": "2300", "province_code": "S", "province": "Santa Fe"},
    {"code": "S2600", "name": "Sucursal Correo Argentino Venado Tuerto", "address": "Belgrano 520", "city": "Venado Tuerto", "cp": "2600", "province_code": "S", "province": "Santa Fe"},
    {"code": "S3560", "name": "Sucursal Correo Argentino Reconquista", "address": "Patricio Diez 780", "city": "Reconquista", "cp": "3560", "province_code": "S", "province": "Santa Fe"},
    {"code": "S2200", "name": "Sucursal Correo Argentino San Lorenzo", "address": "Av. San Martín 1420", "city": "San Lorenzo", "cp": "2200", "province_code": "S", "province": "Santa Fe"},
    # Mendoza (M)
    {"code": "M5500", "name": "Sucursal Correo Argentino Mendoza Central", "address": "Av. San Martín 1098", "city": "Mendoza", "cp": "5500", "province_code": "M", "province": "Mendoza"},
    {"code": "M5501", "name": "Sucursal Correo Argentino Godoy Cruz", "address": "Perito Moreno 160", "city": "Godoy Cruz", "cp": "5501", "province_code": "M", "province": "Mendoza"},
    {"code": "M5519", "name": "Sucursal Correo Argentino Guaymallén", "address": "Libertad 720", "city": "Guaymallén", "cp": "5519", "province_code": "M", "province": "Mendoza"},
    {"code": "M5507", "name": "Sucursal Correo Argentino Luján de Cuyo", "address": "San Martín 250", "city": "Luján de Cuyo", "cp": "5507", "province_code": "M", "province": "Mendoza"},
    {"code": "M5600", "name": "Sucursal Correo Argentino San Rafael", "address": "Av. Hipólito Yrigoyen 165", "city": "San Rafael", "cp": "5600", "province_code": "M", "province": "Mendoza"},
    {"code": "M5570", "name": "Sucursal Correo Argentino San Martín (Mza)", "address": "25 de Mayo 180", "city": "San Martín", "cp": "5570", "province_code": "M", "province": "Mendoza"},
    # Tucumán (T)
    {"code": "T4000", "name": "Sucursal Correo Argentino San Miguel de Tucumán", "address": "25 de Mayo 252", "city": "San Miguel de Tucumán", "cp": "4000", "province_code": "T", "province": "Tucumán"},
    {"code": "T4107", "name": "Sucursal Correo Argentino Yerba Buena", "address": "Av. Aconquija 1650", "city": "Yerba Buena", "cp": "4107", "province_code": "T", "province": "Tucumán"},
    {"code": "T4103", "name": "Sucursal Correo Argentino Tafí Viejo", "address": "Av. Alem 320", "city": "Tafí Viejo", "cp": "4103", "province_code": "T", "province": "Tucumán"},
    {"code": "T4146", "name": "Sucursal Correo Argentino Concepción", "address": "San Martín 1450", "city": "Concepción", "cp": "4146", "province_code": "T", "province": "Tucumán"},
    # Salta (A)
    {"code": "A4400", "name": "Sucursal Correo Argentino Salta Capital", "address": "Deán Funes 140", "city": "Salta", "cp": "4400", "province_code": "A", "province": "Salta"},
    {"code": "A4530", "name": "Sucursal Correo Argentino San Ramón de la Nueva Orán", "address": "Pellegrini 290", "city": "Orán", "cp": "4530", "province_code": "A", "province": "Salta"},
    {"code": "A4560", "name": "Sucursal Correo Argentino Tartagal", "address": "Alberdi 150", "city": "Tartagal", "cp": "4560", "province_code": "A", "province": "Salta"},
    {"code": "A4440", "name": "Sucursal Correo Argentino Metán", "address": "25 de Mayo 120", "city": "San José de Metán", "cp": "4440", "province_code": "A", "province": "Salta"},
    # Entre Ríos (E)
    {"code": "E3100", "name": "Sucursal Correo Argentino Paraná", "address": "25 de Mayo 101", "city": "Paraná", "cp": "3100", "province_code": "E", "province": "Entre Ríos"},
    {"code": "E3200", "name": "Sucursal Correo Argentino Concordia", "address": "La Rioja 620", "city": "Concordia", "cp": "3200", "province_code": "E", "province": "Entre Ríos"},
    {"code": "E2820", "name": "Sucursal Correo Argentino Gualeguaychú", "address": "Urquiza 850", "city": "Gualeguaychú", "cp": "2820", "province_code": "E", "province": "Entre Ríos"},
    {"code": "E3260", "name": "Sucursal Correo Argentino Concepción del Uruguay", "address": "9 de Julio 740", "city": "Concepción del Uruguay", "cp": "3260", "province_code": "E", "province": "Entre Ríos"},
    # Corrientes (W)
    {"code": "W3400", "name": "Sucursal Correo Argentino Corrientes Capital", "address": "San Juan 699", "city": "Corrientes", "cp": "3400", "province_code": "W", "province": "Corrientes"},
    {"code": "W3450", "name": "Sucursal Correo Argentino Goya", "address": "Colón 920", "city": "Goya", "cp": "3450", "province_code": "W", "province": "Corrientes"},
    {"code": "W3230", "name": "Sucursal Correo Argentino Paso de los Libres", "address": "Colón 840", "city": "Paso de los Libres", "cp": "3230", "province_code": "W", "province": "Corrientes"},
    # Misiones (N)
    {"code": "N3300", "name": "Sucursal Correo Argentino Posadas", "address": "Bolívar 1919", "city": "Posadas", "cp": "3300", "province_code": "N", "province": "Misiones"},
    {"code": "N3360", "name": "Sucursal Correo Argentino Oberá", "address": "Av. Libertad 210", "city": "Oberá", "cp": "3360", "province_code": "N", "province": "Misiones"},
    {"code": "N3380", "name": "Sucursal Correo Argentino Eldorado", "address": "Av. San Martín 1640", "city": "Eldorado", "cp": "3380", "province_code": "N", "province": "Misiones"},
    {"code": "N3370", "name": "Sucursal Correo Argentino Puerto Iguazú", "address": "Av. San Martín 190", "city": "Puerto Iguazú", "cp": "3370", "province_code": "N", "province": "Misiones"},
    # Chaco (H)
    {"code": "H3500", "name": "Sucursal Correo Argentino Resistencia", "address": "Av. Sarmiento 199", "city": "Resistencia", "cp": "3500", "province_code": "H", "province": "Chaco"},
    {"code": "H3700", "name": "Sucursal Correo Argentino Sáenz Peña", "address": "San Martín 560", "city": "Presidencia Roque Sáenz Peña", "cp": "3700", "province_code": "H", "province": "Chaco"},
    {"code": "H3540", "name": "Sucursal Correo Argentino Villa Ángela", "address": "25 de Mayo 310", "city": "Villa Ángela", "cp": "3540", "province_code": "H", "province": "Chaco"},
    # Neuquén (Q)
    {"code": "Q8300", "name": "Sucursal Correo Argentino Neuquén Capital", "address": "Rivadavia 155", "city": "Neuquén", "cp": "8300", "province_code": "Q", "province": "Neuquén"},
    {"code": "Q8370", "name": "Sucursal Correo Argentino San Martín de los Andes", "address": "Av. San Martín 860", "city": "San Martín de los Andes", "cp": "8370", "province_code": "Q", "province": "Neuquén"},
    {"code": "Q8340", "name": "Sucursal Correo Argentino Zapala", "address": "Av. San Martín 350", "city": "Zapala", "cp": "8340", "province_code": "Q", "province": "Neuquén"},
    {"code": "Q8322", "name": "Sucursal Correo Argentino Cutral Có", "address": "Carlos H. Rodríguez 220", "city": "Cutral Có", "cp": "8322", "province_code": "Q", "province": "Neuquén"},
    # Río Negro (R)
    {"code": "R8400", "name": "Sucursal Correo Argentino Bariloche", "address": "Moreno 175", "city": "San Carlos de Bariloche", "cp": "8400", "province_code": "R", "province": "Río Negro"},
    {"code": "R8324", "name": "Sucursal Correo Argentino Cipolletti", "address": "Roca 450", "city": "Cipolletti", "cp": "8324", "province_code": "R", "province": "Río Negro"},
    {"code": "R8332", "name": "Sucursal Correo Argentino General Roca", "address": "Tucumán 550", "city": "General Roca", "cp": "8332", "province_code": "R", "province": "Río Negro"},
    {"code": "R8500", "name": "Sucursal Correo Argentino Viedma", "address": "Rivadavia 151", "city": "Viedma", "cp": "8500", "province_code": "R", "province": "Río Negro"},
    # Chubut (U)
    {"code": "U9000", "name": "Sucursal Correo Argentino Comodoro Rivadavia", "address": "San Martín 301", "city": "Comodoro Rivadavia", "cp": "9000", "province_code": "U", "province": "Chubut"},
    {"code": "U9120", "name": "Sucursal Correo Argentino Puerto Madryn", "address": "Belgrano 210", "city": "Puerto Madryn", "cp": "9120", "province_code": "U", "province": "Chubut"},
    {"code": "U9100", "name": "Sucursal Correo Argentino Trelew", "address": "25 de Mayo 180", "city": "Trelew", "cp": "9100", "province_code": "U", "province": "Chubut"},
    {"code": "U9200", "name": "Sucursal Correo Argentino Esquel", "address": "Av. Fontana 540", "city": "Esquel", "cp": "9200", "province_code": "U", "province": "Chubut"},
    # San Juan (J), San Luis (D), Jujuy (Y), Santiago del Estero (G)
    {"code": "J5400", "name": "Sucursal Correo Argentino San Juan Capital", "address": "Av. José Ignacio de la Roza 259", "city": "San Juan", "cp": "5400", "province_code": "J", "province": "San Juan"},
    {"code": "J5425", "name": "Sucursal Correo Argentino Rawson (SJ)", "address": "Av. España Sur 480", "city": "Rawson", "cp": "5425", "province_code": "J", "province": "San Juan"},
    {"code": "D5700", "name": "Sucursal Correo Argentino San Luis Capital", "address": "Av. Illia 298", "city": "San Luis", "cp": "5700", "province_code": "D", "province": "San Luis"},
    {"code": "D5730", "name": "Sucursal Correo Argentino Villa Mercedes", "address": "Pedernera 420", "city": "Villa Mercedes", "cp": "5730", "province_code": "D", "province": "San Luis"},
    {"code": "Y4600", "name": "Sucursal Correo Argentino San Salvador de Jujuy", "address": "Independencia 290", "city": "San Salvador de Jujuy", "cp": "4600", "province_code": "Y", "province": "Jujuy"},
    {"code": "Y4612", "name": "Sucursal Correo Argentino Palpalá", "address": "Av. Martijena 210", "city": "Palpalá", "cp": "4612", "province_code": "Y", "province": "Jujuy"},
    {"code": "Y4512", "name": "Sucursal Correo Argentino Libertador Gral. San Martín", "address": "Av. Libertad 340", "city": "Ledesma", "cp": "4512", "province_code": "Y", "province": "Jujuy"},
    {"code": "G4200", "name": "Sucursal Correo Argentino Santiago del Estero", "address": "Buenos Aires 198", "city": "Santiago del Estero", "cp": "4200", "province_code": "G", "province": "Santiago del Estero"},
    {"code": "G4300", "name": "Sucursal Correo Argentino La Banda", "address": "Av. Belgrano 320", "city": "La Banda", "cp": "4300", "province_code": "G", "province": "Santiago del Estero"},
    {"code": "G4220", "name": "Sucursal Correo Argentino Termas de Río Hondo", "address": "Rivadavia 280", "city": "Termas de Río Hondo", "cp": "4220", "province_code": "G", "province": "Santiago del Estero"},
    # La Pampa (L), Catamarca (K), La Rioja (F), Formosa (P), Santa Cruz (Z), Tierra del Fuego (V)
    {"code": "L6300", "name": "Sucursal Correo Argentino Santa Rosa", "address": "Hilario Lagos 250", "city": "Santa Rosa", "cp": "6300", "province_code": "L", "province": "La Pampa"},
    {"code": "L6360", "name": "Sucursal Correo Argentino General Pico", "address": "Calle 17 Nº 820", "city": "General Pico", "cp": "6360", "province_code": "L", "province": "La Pampa"},
    {"code": "K4700", "name": "Sucursal Correo Argentino Catamarca Capital", "address": "San Martín 753", "city": "San Fernando del Valle de Catamarca", "cp": "4700", "province_code": "K", "province": "Catamarca"},
    {"code": "F5300", "name": "Sucursal Correo Argentino La Rioja Capital", "address": "Av. Perón 258", "city": "La Rioja", "cp": "5300", "province_code": "F", "province": "La Rioja"},
    {"code": "F5360", "name": "Sucursal Correo Argentino Chilecito", "address": "Castro y Bazán 120", "city": "Chilecito", "cp": "5360", "province_code": "F", "province": "La Rioja"},
    {"code": "P3600", "name": "Sucursal Correo Argentino Formosa Capital", "address": "25 de Mayo 310", "city": "Formosa", "cp": "3600", "province_code": "P", "province": "Formosa"},
    {"code": "P3610", "name": "Sucursal Correo Argentino Clorinda", "address": "Av. San Martín 940", "city": "Clorinda", "cp": "3610", "province_code": "P", "province": "Formosa"},
    {"code": "Z9400", "name": "Sucursal Correo Argentino Río Gallegos", "address": "Av. Kirchner 893", "city": "Río Gallegos", "cp": "9400", "province_code": "Z", "province": "Santa Cruz"},
    {"code": "Z9011", "name": "Sucursal Correo Argentino Caleta Olivia", "address": "Av. Independencia 140", "city": "Caleta Olivia", "cp": "9011", "province_code": "Z", "province": "Santa Cruz"},
    {"code": "Z9405", "name": "Sucursal Correo Argentino El Calafate", "address": "Av. del Libertador 1133", "city": "El Calafate", "cp": "9405", "province_code": "Z", "province": "Santa Cruz"},
    {"code": "V9410", "name": "Sucursal Correo Argentino Ushuaia", "address": "San Martín 499", "city": "Ushuaia", "cp": "9410", "province_code": "V", "province": "Tierra del Fuego"},
    {"code": "V9420", "name": "Sucursal Correo Argentino Río Grande", "address": "Rivadavia 580", "city": "Río Grande", "cp": "9420", "province_code": "V", "province": "Tierra del Fuego"},
]

_CA_AGENCY_CACHE = {}
_ORDER_SSE_LOCK = threading.Lock()
_ORDER_SSE_WAITERS = {}
_CA_MANUAL_SYNC_COOLDOWN = {}


_VAPID_LOCK = threading.Lock()
_VAPID_CACHE = {'pub': '', 'priv': ''}


def get_or_create_vapid_keys(conn=None):
    with _VAPID_LOCK:
        if _VAPID_CACHE['pub'] and _VAPID_CACHE['priv']:
            return _VAPID_CACHE['pub'], _VAPID_CACHE['priv']
        cfg = load_config(conn)
        pub = (cfg.get('VAPID_PUBLIC_KEY') or '').strip()
        priv = (cfg.get('VAPID_PRIVATE_PEM') or '').strip()
        if pub and priv:
            _VAPID_CACHE['pub'] = pub
            _VAPID_CACHE['priv'] = priv
            return pub, priv
        try:
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives import serialization
            key = ec.generate_private_key(ec.SECP256R1())
            priv_pem = key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ).decode('ascii')
            pub_raw = key.public_key().public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint
            )
            pub_b64 = base64.urlsafe_b64encode(pub_raw).decode('ascii').rstrip('=')
            save_config({'VAPID_PUBLIC_KEY': pub_b64, 'VAPID_PRIVATE_PEM': priv_pem}, conn)
            _VAPID_CACHE['pub'] = pub_b64
            _VAPID_CACHE['priv'] = priv_pem
            return pub_b64, priv_pem
        except Exception:
            return '', ''


def send_web_push_async(user_id=None, tracking_code: str = '', title: str = '', body: str = '', url: str = '/', tag: str = 'ventaflow-live', badge_count: int = 1):
    def _worker():
        try:
            from pywebpush import webpush, WebPushException
        except Exception:
            return
        conn = get_db()
        try:
            pub, priv_pem = get_or_create_vapid_keys(conn)
            if not (pub and priv_pem):
                return
            rows = []
            if tracking_code:
                rows = conn.execute('SELECT id, endpoint, subscription_json FROM push_subscriptions WHERE tracking_code = ?', (tracking_code.upper(),)).fetchall()
            elif user_id:
                rows = conn.execute('SELECT id, endpoint, subscription_json FROM push_subscriptions WHERE user_id = ? AND tracking_code = ?', (int(user_id), '')).fetchall()
            if not rows:
                return
            payload = json.dumps({
                'title': title[:90],
                'body': body[:180],
                'url': url,
                'tag': tag,
                'badgeCount': badge_count
            }, ensure_ascii=False)
            for r in rows:
                try:
                    sub_info = json.loads(r['subscription_json'] or '{}')
                    if not sub_info.get('endpoint'):
                        continue
                    webpush(
                        subscription_info=sub_info,
                        data=payload,
                        vapid_private_key=priv_pem,
                        vapid_claims={'sub': 'mailto:notificaciones@ventaflow.app'},
                        timeout=8
                    )
                except WebPushException as ex:
                    resp = getattr(ex, 'response', None)
                    if resp is not None and getattr(resp, 'status_code', 0) in (404, 410):
                        try:
                            conn.execute('DELETE FROM push_subscriptions WHERE id = ?', (r['id'],))
                            conn.commit()
                        except Exception:
                            pass
                except Exception:
                    pass
        finally:
            conn.close()

    threading.Thread(target=_worker, daemon=True).start()


def notify_order_realtime(tracking_code: str):
    code = str(tracking_code or '').strip().upper()
    if not code:
        return
    with _ORDER_SSE_LOCK:
        waiters = list(_ORDER_SSE_WAITERS.get(code) or [])
    for ev in waiters:
        try:
            ev.set()
        except Exception:
            pass


def normalize_ar_province(raw: str):
    s = slugify(raw or '').replace('-', ' ').strip()
    if not s:
        return '', ''
    up = str(raw or '').strip().upper()
    for code, cname, aliases in AR_PROVINCES:
        if up == code or s == slugify(cname).replace('-', ' ') or s in aliases:
            return cname, code
    for code, cname, aliases in AR_PROVINCES:
        if any(a in s for a in aliases):
            return cname, code
    return str(raw or '').strip(), ''


def normalize_ar_phone(raw: str) -> str:
    digits = re.sub(r'\D', '', str(raw or ''))
    if digits.startswith('549') and len(digits) >= 12:
        return digits
    if digits.startswith('54') and len(digits) >= 11:
        return '549' + digits[2:]
    if digits.startswith('0'):
        digits = digits[1:]
    return digits


def validate_correo_argentino_7(order_dict: dict) -> dict:
    del_m = str(order_dict.get('delivery_method') or 'delivery')
    cname = str(order_dict.get('customer_name') or '').strip()
    branch = str(order_dict.get('branch_name') or '').strip()
    addr = str(order_dict.get('customer_address') or '').strip()
    prov_raw = str(order_dict.get('customer_province') or '').strip()
    city = str(order_dict.get('customer_city') or '').strip()
    cp_raw = str(order_dict.get('customer_postal_code') or '').strip()
    email = str(order_dict.get('customer_email') or '').strip()
    phone = str(order_dict.get('customer_phone') or '').strip()

    prov_name, prov_code = normalize_ar_province(prov_raw)
    cp_m = re.search(r'(\d{4})', cp_raw)
    cp4 = cp_m.group(1) if cp_m else ''
    phone_digits = re.sub(r'\D', '', phone)

    missing = []
    if len(cname) < 3 or cname.lower() == 'cliente':
        missing.append('Nombre Completo')
    if del_m == 'branch':
        if len(branch) < 3:
            missing.append('Sucursal Correo Argentino')
    elif del_m == 'delivery':
        if len(addr) < 4:
            missing.append('Dirección')
    if not prov_code:
        missing.append('Provincia')
    if len(city) < 2:
        missing.append('Localidad')
    if not cp4 or not (1000 <= int(cp4) <= 9499):
        missing.append('Código Postal')
    if not email or '@' not in email or '.' not in email.split('@')[-1]:
        missing.append('Mail')
    if len(phone_digits) < 8:
        missing.append('Celular')

    return {
        'ok': len(missing) == 0,
        'missing': missing,
        'score': max(0, 7 - len(missing)),
        'province_name': prov_name,
        'province_code': prov_code,
        'cp4': cp4,
        'phone_clean': normalize_ar_phone(phone),
    }


_CA_WEB_LOCS_CACHE = {}
_CA_WEB_SUC_CACHE = {}


def _ca_post_wsfacade(params_dict, timeout=8):
    data = urllib.parse.urlencode(params_dict).encode('utf-8')
    req = urllib.request.Request(
        'https://www.correoargentino.com.ar/sites/all/modules/custom/ca_forms/api/wsFacade.php',
        data=data,
        headers={
            'User-Agent': 'Mozilla/5.0 (compatible; VentaFlowPOS/16.0)',
            'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'
        },
        method='POST'
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode('utf-8-sig', errors='replace')


def fetch_correo_web_official_agencies(prov_code: str, cp_q: int = 0, city_q: str = '', q_search: str = ''):
    """Consulta en vivo el padrón oficial de sucursales y horarios de www.correoargentino.com.ar (con caché 6h)."""
    if not prov_code:
        return []
    now_t = time.time()
    cached_locs = _CA_WEB_LOCS_CACHE.get(prov_code)
    if cached_locs and (now_t - cached_locs['at']) < 21600:
        locs = cached_locs['locs']
    else:
        try:
            raw_locs = _ca_post_wsfacade({'action': 'localidades', 'provincia': prov_code}, timeout=8)
            locs = json.loads(raw_locs) if raw_locs.strip().startswith('[') else []
            if locs:
                _CA_WEB_LOCS_CACHE[prov_code] = {'at': now_t, 'locs': locs}
        except Exception:
            locs = []
    if not locs:
        return []

    search_norm = slugify(q_search or city_q).replace('-', ' ') if (q_search or city_q) else ''
    terms = [t for t in search_norm.split() if len(t) >= 2]
    scored = []
    for loc in locs:
        lid = loc.get('id')
        if not lid:
            continue
        lcp = extract_ar_cp_number(loc.get('cp') or '')
        lname = str(loc.get('nombre') or '').strip()
        lpart = str(loc.get('partido') or '').strip()
        hay = slugify(f"{lname} {lpart} {lcp}").replace('-', ' ')
        score = 999999
        if cp_q >= 1000 and lcp == cp_q:
            score = 0
            if terms and all(t in hay for t in terms):
                score = -10
        elif terms and all(t in hay for t in terms):
            score = 5 + (abs(lcp - cp_q) if (cp_q >= 1000 and lcp >= 1000) else 0)
        elif cp_q >= 1000 and lcp >= 1000 and abs(lcp - cp_q) <= 15:
            score = 20 + abs(lcp - cp_q)
        if score < 999999:
            scored.append((score, loc))
    scored.sort(key=lambda x: x[0])
    chosen_locs = []
    seen_ids = set()
    for _, loc in scored:
        lid = str(loc.get('id'))
        if lid not in seen_ids:
            seen_ids.add(lid)
            chosen_locs.append(loc)
        if len(chosen_locs) >= 3:
            break

    prov_name = normalize_ar_province(prov_code)[0]
    results = []
    seen_addr = set()
    for loc in chosen_locs:
        lid = str(loc.get('id'))
        lcp = str(extract_ar_cp_number(loc.get('cp') or '') or loc.get('cp') or '').strip()
        lname = str(loc.get('nombre') or '').strip().title()
        c_suc = _CA_WEB_SUC_CACHE.get(lid)
        if c_suc and (now_t - c_suc['at']) < 21600:
            parsed_list = c_suc['branches']
        else:
            parsed_list = []
            try:
                raw_html = _ca_post_wsfacade({'action': 'sucursales', 'provincia': prov_code, 'localidad': lid, 'servicios': ''}, timeout=8)
                blocks = re.findall(r'<address>(.*?)</address>(.*?)(?=<address>|$)', raw_html, re.S | re.I)
                for b_idx, (addr_html, tail_html) in enumerate(blocks[:10]):
                    lines = [
                        re.sub(r'\s+', ' ', _html_mod.unescape(re.sub(r'<[^>]+>', '', seg))).strip()
                        for seg in re.split(r'<br\s*/?>|</br>', addr_html, flags=re.I)
                    ]
                    lines = [ln for ln in lines if ln]
                    if not lines:
                        continue
                    title_raw = lines[0]
                    title_clean = re.sub(r'^SUCURSAL\s*:\s*', '', title_raw, flags=re.I).strip().title()
                    street = lines[1] if len(lines) > 1 else ''
                    city_ln = lines[2].title() if len(lines) > 2 else lname
                    m_hr = re.search(r'HORARIOS\s*:\s*</strong>\s*([^<]+)', tail_html, re.I)
                    hours = re.sub(r'\s+', ' ', _html_mod.unescape(m_hr.group(1))).strip() if m_hr else ''
                    parsed_list.append({
                        'code': f"CA-{prov_code}-{lid}-{b_idx}",
                        'name': f"Sucursal Correo Argentino {title_clean}" if title_clean else f"Sucursal Correo Argentino {lname}",
                        'address': street,
                        'hours': hours,
                        'city': city_ln or lname,
                        'cp': lcp,
                        'province_code': prov_code,
                        'province': prov_name,
                        'official_live': True
                    })
                _CA_WEB_SUC_CACHE[lid] = {'at': now_t, 'branches': parsed_list}
            except Exception:
                parsed_list = []
        for br in parsed_list:
            k_dup = f"{br['name'].lower()}|{br['address'].lower()}"
            if k_dup not in seen_addr:
                seen_addr.add(k_dup)
                results.append(br)
    return results


def fetch_micorreo_agencies(province_raw: str = '', ca_user: str = '', ca_pass: str = '', ca_agreement: str = ''):
    _, prov_code = normalize_ar_province(province_raw)
    cache_key = f"{ca_user or 'curated'}:{prov_code or 'ALL'}"
    now_t = time.time()
    cached = _CA_AGENCY_CACHE.get(cache_key)
    if cached and (now_t - cached['at']) < 1800:
        return cached['source'], cached['agencies']

    if ca_user and ca_pass and prov_code:
        try:
            cred_b64 = base64.b64encode(f"{ca_user}:{ca_pass}".encode('utf-8')).decode('ascii')
            t_req = urllib.request.Request(
                'https://api.correoargentino.com.ar/micorreo/v1/token',
                data=b'',
                headers={'Authorization': f'Basic {cred_b64}', 'User-Agent': 'VentaFlow-Logistics/13.0'},
                method='POST'
            )
            with urllib.request.urlopen(t_req, timeout=10) as t_rs:
                jwt_tok = json.loads(t_rs.read().decode('utf-8')).get('token', '')
            if jwt_tok:
                qs = f"provinceCode={prov_code}"
                if ca_agreement:
                    qs = f"customerId={urllib.parse.quote(ca_agreement)}&{qs}"
                a_req = urllib.request.Request(
                    f"https://api.correoargentino.com.ar/micorreo/v1/agencies?{qs}",
                    headers={'Authorization': f'Bearer {jwt_tok}', 'User-Agent': 'VentaFlow-Logistics/13.0'},
                    method='GET'
                )
                with urllib.request.urlopen(a_req, timeout=10) as a_rs:
                    raw_ag = json.loads(a_rs.read().decode('utf-8'))
                items = raw_ag if isinstance(raw_ag, list) else (raw_ag.get('agencies') or [])
                out = []
                for ag in items[:300]:
                    loc = ag.get('location') or {}
                    adr = loc.get('address') or {}
                    st_name = adr.get('streetName') or ''
                    st_num = adr.get('streetNumber') or ''
                    out.append({
                        'code': str(ag.get('code') or '').strip(),
                        'name': str(ag.get('name') or 'Sucursal Correo Argentino').strip(),
                        'address': f"{st_name} {st_num}".strip(),
                        'city': str(adr.get('city') or adr.get('locality') or '').strip(),
                        'cp': str(adr.get('postalCode') or '').strip(),
                        'province_code': prov_code,
                        'province': normalize_ar_province(prov_code)[0],
                    })
                if out:
                    _CA_AGENCY_CACHE[cache_key] = {'at': now_t, 'source': 'micorreo_live', 'agencies': out}
                    return 'micorreo_live', out
        except Exception:
            pass

    fallback = [a for a in CA_CURATED_AGENCIES if not prov_code or a['province_code'] == prov_code]
    _CA_AGENCY_CACHE[cache_key] = {'at': now_t, 'source': 'curated_ar', 'agencies': fallback}
    return 'curated_ar', fallback


def import_orders_to_micorreo_api(conn, user_id: int, order_ids=None) -> dict:
    prof = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (user_id,)).fetchone()
    if not prof:
        return {'ok': False, 'error': 'Perfil de tienda no encontrado.'}
    ca_user = (prof['ca_api_user'] or '').strip()
    ca_pass = decrypt_secret(prof['ca_api_pass'] or '', conn).strip()
    ca_agr = (prof['ca_agreement'] or '').strip()
    if not (ca_user and ca_pass):
        return {
            'ok': False,
            'needs_credentials': True,
            'error': 'Configura tu Usuario y Clave API de MiCorreo en Configuración → Correo Argentino para importar directo (o usa el botón MiCorreo .CSV oficial).'
        }
    if order_ids:
        placeholders = ','.join(['?'] * len(order_ids[:30]))
        rows = conn.execute(
            f"SELECT * FROM orders WHERE user_id = ? AND dispatch_status != 'cancelled' AND delivery_method != 'pickup' AND id IN ({placeholders})",
            [user_id] + [str(x) for x in order_ids[:30]]
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM orders WHERE user_id = ? AND dispatch_status IN ('to_prepare', 'preparing', 'packed') AND delivery_method != 'pickup' ORDER BY created_at ASC LIMIT 30",
            (user_id,)
        ).fetchall()

    if not rows:
        return {'ok': False, 'error': 'No hay pedidos pendientes de envío para importar a MiCorreo.'}

    try:
        cred_b64 = base64.b64encode(f"{ca_user}:{ca_pass}".encode('utf-8')).decode('ascii')
        t_req = urllib.request.Request(
            'https://api.correoargentino.com.ar/micorreo/v1/token',
            data=b'',
            headers={'Authorization': f'Basic {cred_b64}', 'User-Agent': 'VentaFlow-Logistics/13.0'},
            method='POST'
        )
        with urllib.request.urlopen(t_req, timeout=12) as t_rs:
            jwt_tok = json.loads(t_rs.read().decode('utf-8')).get('token', '')
        if not jwt_tok:
            return {'ok': False, 'error': 'Correo Argentino no devolvió token de sesión. Verifica tus credenciales MiCorreo.'}
    except Exception as e:
        return {'ok': False, 'error': f'No se pudo autenticar con MiCorreo API: {e}'}

    imported = []
    skipped = []
    errors = []
    for o in rows:
        od = dict(o)
        val = validate_correo_argentino_7(od)
        if not val['ok']:
            skipped.append({'folio': od['folio_number'], 'tracking_code': od['tracking_code'], 'missing': val['missing']})
            continue
        is_branch = od.get('delivery_method') == 'branch'
        street_raw = str(od.get('customer_address') or '').split(',')[0].strip()
        m_st = re.match(r'^(.+?)\s+(\d+)(.*)$', street_raw)
        st_name = (m_st.group(1) if m_st else street_raw)[:60] or 'Sin Calle'
        st_num = (m_st.group(2) if m_st else '0')[:10]

        orig_addr_raw = str(prof['address'] or 'Av. Principal 100').split(',')[0].strip()
        m_orig = re.match(r'^(.+?)\s+(\d+)(.*)$', orig_addr_raw)
        orig_st_name = (m_orig.group(1) if m_orig else orig_addr_raw)[:60] or 'Av. Principal'
        orig_st_num = (m_orig.group(2) if m_orig else 'S/N')[:10]

        # Calcular peso real desde items_json y products.weight_grams (v20)
        real_weight_g = 0
        try:
            o_items = json.loads(od.get('items_json') or '[]')
            for oi in (o_items if isinstance(o_items, list) else []):
                qty_i = max(1, int(oi.get('quantity') or 1))
                pid_i = str(oi.get('productId') or '').strip()
                pw_g = 20
                if pid_i:
                    pr = conn.execute('SELECT weight_grams FROM products WHERE id = ? AND user_id = ?', (pid_i, user_id)).fetchone()
                    if pr and pr['weight_grams']:
                        pw_g = max(1, int(pr['weight_grams']))
                real_weight_g += pw_g * qty_i
        except Exception:
            real_weight_g = 0
        real_weight_g = max(20, min(25000, real_weight_g or 20))

        pkg_h = max(1, min(150, int((prof['pkg_height_cm'] if 'pkg_height_cm' in prof.keys() else 10) or 10)))
        pkg_w = max(1, min(150, int((prof['pkg_width_cm'] if 'pkg_width_cm' in prof.keys() else 15) or 15)))
        pkg_l = max(1, min(150, int((prof['pkg_length_cm'] if 'pkg_length_cm' in prof.keys() else 20) or 20)))
        agency_code = (od.get('branch_agency_code') or '').strip()[:12] or re.sub(r'[^A-Za-z0-9]', '', od.get('branch_name') or '')[:12]

        payload = {
            'customerId': ca_agr,
            'extOrderId': od['tracking_code'],
            'orderNumber': od['folio_number'].lstrip('#'),
            'sender': {
                'name': (prof['name'] or 'Tienda')[:60],
                'phone': normalize_ar_phone(prof['phone'] or ''),
                'originAddress': {
                    'streetName': orig_st_name,
                    'streetNumber': orig_st_num,
                    'city': (prof['origin_province'] or 'CABA')[:40],
                    'provinceCode': normalize_ar_province(prof['origin_province'] or 'CABA')[1] or 'C',
                    'postalCode': re.sub(r'\D', '', prof['origin_postal_code'] or '1000')[:4] or '1000',
                }
            },
            'recipient': {
                'name': od['customer_name'][:60],
                'phone': val['phone_clean'],
                'cellPhone': val['phone_clean'],
                'email': od['customer_email'],
            },
            'shipping': {
                'deliveryType': 'S' if is_branch else 'D',
                'productType': 'CP',
                'agency': agency_code if is_branch else '',
                'address': {
                    'streetName': st_name,
                    'streetNumber': st_num,
                    'city': (od.get('customer_city') or '')[:40],
                    'provinceCode': val['province_code'],
                    'postalCode': val['cp4'],
                },
                'weight': real_weight_g,
                'declaredValue': round(float(od.get('total') or 0), 2),
                'height': pkg_h,
                'length': pkg_l,
                'width': pkg_w,
            }
        }
        try:
            imp_req = urllib.request.Request(
                'https://api.correoargentino.com.ar/micorreo/v1/shipping/import',
                data=json.dumps(payload).encode('utf-8'),
                headers={'Authorization': f'Bearer {jwt_tok}', 'Content-Type': 'application/json', 'User-Agent': 'VentaFlow-Logistics/20.0'},
                method='POST'
            )
            with urllib.request.urlopen(imp_req, timeout=12) as imp_rs:
                imp_data = json.loads(imp_rs.read().decode('utf-8') or '{}')
            returned_trk = str(imp_data.get('trackingNumber') or imp_data.get('tracking_number') or imp_data.get('shippingId') or '').strip()[:64]
            returned_pdf = str(imp_data.get('label') or imp_data.get('labelPdf') or imp_data.get('pdf') or '').strip()
            tl_new = append_timeline_event(
                od['timeline_json'],
                'micorreo_imported',
                'Envío cargado automáticamente en MiCorreo (Correo Argentino)',
                f"Peso {real_weight_g}g · CP {val['cp4']}" + (f" · Guía {returned_trk}" if returned_trk else '')
            )
            conn.execute(
                '''UPDATE orders
                   SET timeline_json = ?,
                       shipping_carrier = CASE WHEN ? != '' THEN 'Correo Argentino' ELSE shipping_carrier END,
                       shipping_tracking = CASE WHEN ? != '' THEN ? ELSE shipping_tracking END,
                       correo_label_pdf_b64 = CASE WHEN ? != '' THEN ? ELSE correo_label_pdf_b64 END
                   WHERE id = ? AND user_id = ?''',
                (tl_new, returned_trk, returned_trk, returned_trk, returned_pdf, returned_pdf, od['id'], user_id)
            )
            conn.commit()
            notify_order_realtime(od['tracking_code'])
            imported.append({'folio': od['folio_number'], 'tracking_code': od['tracking_code'], 'tracking_number': returned_trk, 'has_label_pdf': bool(returned_pdf), 'weight_grams': real_weight_g, 'response': imp_data})
        except Exception as e:
            errors.append({'folio': od['folio_number'], 'error': str(e)[:140]})

    return {'ok': True, 'imported_count': len(imported), 'imported': imported, 'skipped': skipped, 'errors': errors}


def classify_carrier_event_text(ev_text: str) -> str:
    up = str(ev_text or '').upper()
    if any(k in up for k in ('ENTREGADO', 'PIEZA ENTREGADA', 'ENTREGA EFECTUADA')):
        return 'delivered'
    if any(k in up for k in ('DEVUELTO A ORIGEN', 'RECHAZADO', 'DOMICILIO INCOMPLETO', 'DOMICILIO ERRONEO', 'VISITA SIN MORADORES', 'NO RESPONDE')):
        return 'incident'
    if any(k in up for k in ('EN ESPERA EN SUCURSAL', 'DISPONIBLE PARA RETIRAR', 'DISPONIBLE EN SUCURSAL', 'LLEGADA A SUCURSAL DE DESTINO', 'EN SUCURSAL PARA RETIRO')):
        return 'at_branch'
    if any(k in up for k in ('EN PROCESO DE CLASIFICACION', 'EN CAMINO', 'EN PODER DEL DISTRIBUIDOR', 'INGRESO AL CORREO', 'DESPACHADO')):
        return 'dispatched'
    return ''


def sync_correo_argentino_orders(target_user_id=None) -> int:
    updated_count = 0
    conn = get_db()
    try:
        if target_user_id is not None:
            profs = conn.execute("SELECT * FROM store_profiles WHERE user_id = ? AND ca_api_user != '' AND ca_api_pass != ''", (target_user_id,)).fetchall()
        else:
            profs = conn.execute("SELECT * FROM store_profiles WHERE ca_api_user != '' AND ca_api_pass != ''").fetchall()
        cfg = load_config(conn)
        base_url = (cfg.get('PUBLIC_BASE_URL') or os.environ.get('RENDER_EXTERNAL_URL') or '').rstrip('/')
        for prof in profs:
            ca_user = (prof['ca_api_user'] or '').strip()
            ca_pass = decrypt_secret(prof['ca_api_pass'] or '', conn).strip()
            if not (ca_user and ca_pass):
                continue
            orders = conn.execute(
                "SELECT * FROM orders WHERE user_id = ? AND shipping_tracking != '' AND dispatch_status IN ('dispatched', 'at_branch') LIMIT 40",
                (prof['user_id'],)
            ).fetchall()
            if not orders:
                continue
            try:
                cred_b64 = base64.b64encode(f"{ca_user}:{ca_pass}".encode('utf-8')).decode('ascii')
                t_req = urllib.request.Request(
                    'https://api.correoargentino.com.ar/micorreo/v1/token',
                    data=b'',
                    headers={'Authorization': f'Basic {cred_b64}', 'User-Agent': 'VentaFlow-Logistics/12.0'},
                    method='POST'
                )
                with urllib.request.urlopen(t_req, timeout=10) as t_rs:
                    tok_data = json.loads(t_rs.read().decode('utf-8'))
                jwt_tok = tok_data.get('token', '')
                if not jwt_tok:
                    continue
                for o in orders:
                    guide = re.sub(r'[^A-Za-z0-9]', '', o['shipping_tracking'] or '')
                    if len(guide) < 8:
                        continue
                    q_req = urllib.request.Request(
                        f'https://api.correoargentino.com.ar/micorreo/v1/shipping/tracking?shippingId={guide}',
                        headers={'Authorization': f'Bearer {jwt_tok}', 'User-Agent': 'VentaFlow-Logistics/12.0'},
                        method='GET'
                    )
                    with urllib.request.urlopen(q_req, timeout=10) as q_rs:
                        tr_res = json.loads(q_rs.read().decode('utf-8'))
                    events = tr_res if isinstance(tr_res, list) else (tr_res.get('events') or tr_res.get('eventos') or [])
                    detected_stage = ''
                    detected_desc = ''
                    for ev in events:
                        txt = ' '.join(str(ev.get(k) or '') for k in ('event', 'status', 'estado', 'description', 'descripcion', 'branch', 'planta'))
                        st_cand = classify_carrier_event_text(txt)
                        if st_cand == 'delivered':
                            detected_stage = 'delivered'
                            detected_desc = txt.strip()[:160]
                            break
                        if st_cand == 'at_branch' and detected_stage != 'delivered':
                            detected_stage = 'at_branch'
                            detected_desc = txt.strip()[:160]
                    if detected_stage and detected_stage != o['dispatch_status']:
                        now_iso = utc_now().isoformat()
                        if detected_stage == 'at_branch':
                            tl_new = append_timeline_event(o['timeline_json'], 'at_branch', '¡Llegó a Sucursal Correo Argentino! Listo para retirar con DNI', detected_desc or f"Guía {o['shipping_tracking']}")
                            conn.execute("UPDATE orders SET dispatch_status = 'at_branch', branch_arrived_at = ?, timeline_json = ? WHERE id = ?", (now_iso, tl_new, o['id']))
                        elif detected_stage == 'delivered':
                            tl_new = append_timeline_event(o['timeline_json'], 'delivered', 'Entrega confirmada automáticamente por Correo Argentino', detected_desc or f"Guía {o['shipping_tracking']}")
                            conn.execute("UPDATE orders SET dispatch_status = 'delivered', timeline_json = ? WHERE id = ?", (tl_new, o['id']))
                        conn.commit()
                        updated_count += 1
                        notify_order_realtime(o['tracking_code'])
                        if o['customer_email']:
                            t_url = f"{base_url}/seguimiento.html?code={o['tracking_code']}" if base_url else f"/seguimiento.html?code={o['tracking_code']}"
                            send_stage_notification_async(o['customer_email'], prof['name'], o['folio_number'], o['tracking_code'], detected_stage, t_url, f"Guía Correo Argentino: {o['shipping_tracking']}")
            except Exception:
                pass
    finally:
        conn.close()
    return updated_count


def auto_release_expired_unpaid_orders(target_user_id=None):
    """Cancela automáticamente pedidos impagos sin comprobante que superen unpaid_cancel_hours y devuelve su stock."""
    released = 0
    conn = get_db()
    try:
        if target_user_id is not None:
            profs = conn.execute(
                "SELECT user_id, unpaid_cancel_hours FROM store_profiles WHERE user_id = ? AND unpaid_cancel_hours > 0",
                (target_user_id,)
            ).fetchall()
        else:
            profs = conn.execute(
                "SELECT user_id, unpaid_cancel_hours FROM store_profiles WHERE unpaid_cancel_hours > 0"
            ).fetchall()
        now_dt = datetime.now(timezone.utc)
        for p in profs:
            uid = int(p['user_id'])
            hrs = max(1, min(168, int(p['unpaid_cancel_hours'] or 0)))
            cutoff = now_dt - timedelta(hours=hrs)
            with get_merchant_order_lock(uid):
                pending = conn.execute(
                    """SELECT * FROM orders
                       WHERE user_id = ? AND payment_status = 'pending'
                         AND dispatch_status = 'to_prepare'
                         AND (transfer_proof_url IS NULL OR transfer_proof_url = '')""",
                    (uid,)
                ).fetchall()
                for o in pending:
                    raw_ts = str(o['created_at'] or '').strip()
                    if not raw_ts:
                        continue
                    try:
                        odt = datetime.fromisoformat(raw_ts.replace('Z', '+00:00'))
                        if odt.tzinfo is None:
                            odt = odt.replace(tzinfo=timezone.utc)
                    except Exception:
                        continue
                    if odt > cutoff:
                        continue
                    restock_order_items(conn, uid, o['items_json'])
                    tl_json = append_timeline_event(
                        o['timeline_json'],
                        'cancelled',
                        'Reserva liberada automáticamente',
                        f'Superó {hrs}h sin pago confirmado. El stock regresó automáticamente al catálogo.'
                    )
                    conn.execute(
                        """UPDATE orders
                           SET dispatch_status = 'cancelled', payment_status = 'cancelled',
                               subtotal = 0, discount_amount = 0, shipping_cost = 0, tax_amount = 0,
                               total = 0, total_cost = 0, net_profit = 0, timeline_json = ?
                           WHERE id = ? AND user_id = ?""",
                        (tl_json, o['id'], uid)
                    )
                    conn.commit()
                    notify_order_realtime(o['tracking_code'])
                    released += 1
    except Exception:
        pass
    finally:
        conn.close()
    return released


def start_keepalive_daemon():
    def _loop():
        try:
            run_daily_auto_backup()
        except Exception:
            pass
        ticks = 0
        while True:
            time.sleep(540)  # cada 9 min (< 15 min de reposo de Render Free)
            ticks += 1
            try:
                c = get_db()
                try:
                    cleanup_expired_auth_tokens(c)
                finally:
                    c.close()
                if ticks % 2 == 0:  # cada ~18 min sincroniza guías activas con Correo Argentino MiCorreo API y libera reservas impagas vencidas
                    sync_correo_argentino_orders()
                    auto_release_expired_unpaid_orders()
                if ticks % 80 == 0:  # cada ~12 horas asegura respaldo diario fresco
                    run_daily_auto_backup()
                cfg = load_config()
                base = (cfg.get('PUBLIC_BASE_URL') or os.environ.get('RENDER_EXTERNAL_URL') or '').rstrip('/')
                if base.startswith('https://'):
                    req = urllib.request.Request(f"{base}/api/ping", headers={'User-Agent': 'VentaFlow-KeepAlive/12.0'})
                    with urllib.request.urlopen(req, timeout=10) as _:
                        pass
            except Exception:
                pass

    t = threading.Thread(target=_loop, daemon=True)
    t.start()


def sign_order_proof_sig(order_id: str, user_id: int, conn=None) -> str:
    master = get_master_key(conn)
    return hmac.new(master, f"vf-proof:{order_id}:{int(user_id)}".encode('utf-8'), hashlib.sha256).hexdigest()[:24]


def slim_product_for_client(p_dict: dict) -> dict:
    out = dict(p_dict)
    pid = out.get('id') or ''
    img_u = out.get('image_url') or ''
    if pid and img_u.startswith('data:image/'):
        vtag = hashlib.sha1(img_u.encode('ascii', errors='ignore')).hexdigest()[:10]
        out['image_url'] = f"/api/public/media/product/{pid}?v={vtag}"
    try:
        gal = json.loads(out.get('gallery_json') or '[]')
        if isinstance(gal, list) and gal:
            slim_gal = []
            for idx, g in enumerate(gal):
                if isinstance(g, str) and g.startswith('data:image/') and pid:
                    gtag = hashlib.sha1(g.encode('ascii', errors='ignore')).hexdigest()[:10]
                    slim_gal.append(f"/api/public/media/product/{pid}/gallery/{idx}?v={gtag}")
                elif isinstance(g, str) and g:
                    slim_gal.append(g)
            out['gallery_json'] = json.dumps(slim_gal, ensure_ascii=False)
    except Exception:
        pass
    return out


def slim_order_for_client(o_dict: dict, conn=None) -> dict:
    out = dict(o_dict)
    tcode = out.get('tracking_code') or ''
    oid = out.get('id') or ''
    uid = int(out.get('user_id') or 0)
    pp = out.get('packing_photo_url') or ''
    if tcode and pp.startswith('data:image/'):
        vtag = hashlib.sha1(pp.encode('ascii', errors='ignore')).hexdigest()[:10]
        out['packing_photo_url'] = f"/api/public/media/packing/{tcode}?v={vtag}"
    pop = out.get('packing_open_photo_url') or ''
    if tcode and pop.startswith('data:image/'):
        vtag = hashlib.sha1(pop.encode('ascii', errors='ignore')).hexdigest()[:10]
        out['packing_open_photo_url'] = f"/api/public/media/packing-open/{tcode}?v={vtag}"
    tp = out.get('transfer_proof_url') or ''
    if oid and uid and tp.startswith('data:image/'):
        vtag = hashlib.sha1(tp.encode('ascii', errors='ignore')).hexdigest()[:10]
        sig = sign_order_proof_sig(oid, uid, conn)
        out['transfer_proof_url'] = f"/api/media/order-proof/{oid}?sig={sig}&v={vtag}"
    out['has_correo_label_pdf'] = bool((out.get('correo_label_pdf_b64') or '').strip())
    out.pop('correo_label_pdf_b64', None)
    out['dispatch_gate'] = compute_dispatch_gate(out)
    return out


def compute_dispatch_gate(order_dict: dict) -> dict:
    d_method = str(order_dict.get('delivery_method') or 'delivery').strip().lower()
    p_status = str(order_dict.get('payment_status') or 'pending').strip().lower()
    ship_cost = float(order_dict.get('shipping_cost') or 0)
    ship_pay_st = str(order_dict.get('shipping_payment_status') or 'included').strip().lower()
    override = bool(order_dict.get('dispatch_gate_override'))

    products_paid = (p_status == 'paid')
    if d_method == 'pickup' or ship_cost <= 0:
        shipping_paid = True
    elif ship_pay_st == 'pending':
        shipping_paid = False
    elif ship_pay_st == 'paid':
        shipping_paid = True
    else:
        # 'included': paid together with main order total
        shipping_paid = products_paid

    if d_method == 'pickup':
        correo_ok = True
        ca_missing = []
    else:
        ca_v = validate_correo_argentino_7(order_dict)
        ca_missing = list(ca_v.get('missing') or [])
        if d_method == 'branch' and not str(order_dict.get('branch_name') or '').strip():
            if 'Sucursal Correo' not in ca_missing:
                ca_missing.append('Sucursal Correo')
        correo_ok = (len(ca_missing) == 0)

    missing_reasons = []
    if not products_paid:
        missing_reasons.append('Falta abonar el pedido')
    if not shipping_paid:
        missing_reasons.append(f"Falta abonar envío (${ship_cost:,.0f})")
    if not correo_ok:
        missing_reasons.append(f"Faltan datos Correo: {', '.join(ca_missing[:3])}")

    ready = override or (products_paid and shipping_paid and correo_ok)
    return {
        'ready': ready,
        'override': override,
        'products_paid': products_paid,
        'shipping_paid': shipping_paid,
        'correo_ok': correo_ok,
        'missing_reasons': missing_reasons,
    }


class PayloadTooLargeError(Exception):
    pass


class SaaSHandler(http.server.BaseHTTPRequestHandler):
    server_version = "VentaFlowSecure/6.0"
    sys_version = ""

    def setup(self):
        super().setup()
        try:
            self.request.settimeout(15.0)
        except Exception:
            pass

    def log_message(self, fmt, *args):
        sys.stdout.write("%s - [%s] %s\n" % (self.get_client_ip(), self.log_date_time_string(), fmt % args))

    def get_client_ip(self) -> str:
        peer_ip = (self.client_address[0] if self.client_address else '0.0.0.0')[:64]
        is_trusted_proxy = (
            peer_ip == '::1'
            or peer_ip.startswith('127.')
            or peer_ip.startswith('10.')
            or peer_ip.startswith('192.168.')
            or bool(re.match(r'^172\.(1[6-9]|2\d|3[0-1])\.', peer_ip))
        )
        hdrs = getattr(self, 'headers', None) or {}
        if is_trusted_proxy:
            xff = hdrs.get('X-Forwarded-For', '').strip()
            if xff:
                # Toma el último salto agregado por el balanceador de Render (ignora True-Client-IP falsificable)
                parts = [p.strip() for p in xff.split(',') if p.strip()]
                if parts:
                    return parts[-1][:64]
        return peer_ip

    def is_allowed_origin(self, origin: str) -> bool:
        if not origin:
            return True
        host = (self.headers.get('Host') or '').strip()
        if host and (origin == f"https://{host}" or origin == f"http://{host}"):
            return True
        if origin.startswith('http://localhost:') or origin == 'http://localhost' or origin.startswith('http://127.0.0.1:') or origin == 'http://127.0.0.1':
            return True
        return False

    def verify_mutation_security(self, path: str, require_json_if_body: bool = True) -> bool:
        if path.startswith('/api/webhooks/'):
            return True
        origin = (self.headers.get('Origin') or '').strip()
        if origin and not self.is_allowed_origin(origin):
            self.send_json(403, {'error': 'Origen no autorizado.'})
            return False
        if require_json_if_body:
            try:
                length = int(self.headers.get('Content-Length', 0) or 0)
            except Exception:
                length = 0
            if length > 0:
                ctype = (self.headers.get('Content-Type') or '').lower()
                if 'application/json' not in ctype:
                    self.send_json(415, {'error': 'Se requiere Content-Type: application/json.'})
                    return False
        return True

    def send_security_headers(self):
        origin = self.headers.get('Origin', '')
        if origin and self.is_allowed_origin(origin):
            self.send_header('Access-Control-Allow-Origin', origin)
            self.send_header('Vary', 'Origin')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Permitted-Cross-Domain-Policies', 'none')
        corp_val = 'cross-origin' if getattr(self, 'path', '').startswith('/og/') else 'same-origin'
        self.send_header('Cross-Origin-Resource-Policy', corp_val)
        self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
        self.send_header('Permissions-Policy', 'camera=(self), microphone=(), geolocation=(), payment=()')
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin-allow-popups')
        if self.headers.get('X-Forwarded-Proto') == 'https':
            self.send_header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
        self.send_header(
            'Content-Security-Policy',
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://unpkg.com; "
            "style-src 'self' 'unsafe-inline'; "
            "font-src 'self' data:; "
            "img-src 'self' data: blob: https:; "
            "worker-src 'self' blob:; "
            "connect-src 'self' https://api.mercadopago.com; "
            "frame-ancestors 'none'; object-src 'none'; base-uri 'self';"
        )

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_security_headers()
        self.end_headers()

    def _accepts_gzip(self) -> bool:
        return 'gzip' in (self.headers.get('Accept-Encoding') or '').lower()

    def send_json(self, code, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        use_gz = self._accepts_gzip() and len(body) >= 1024
        if use_gz:
            body = gzip.compress(body, compresslevel=5)
        self.send_response(code)
        self.send_security_headers()
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        if use_gz:
            self.send_header('Content-Encoding', 'gzip')
            self.send_header('Vary', 'Accept-Encoding')
        if extra_headers:
            for hk, hv in extra_headers.items():
                self.send_header(hk, hv)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def serve_static_allowlisted(self, route_path: str, head_only: bool = False):
        content_type = PUBLIC_STATIC_FILES.get(route_path)
        if not content_type:
            self.send_json(403, {'error': 'Acceso denegado por política de seguridad.'})
            return
        rel = route_path.lstrip('/')
        full_path = os.path.abspath(os.path.join(BASE_DIR, rel))
        if not full_path.startswith(os.path.abspath(BASE_DIR) + os.sep) or not os.path.isfile(full_path):
            self.send_json(404, {'error': 'Recurso no encontrado.'})
            return
        with open(full_path, 'rb') as f:
            content = f.read()
        use_gz = self._accepts_gzip() and len(content) >= 1024 and not route_path.endswith(('.png', '.jpg', '.jpeg', '.webp'))
        if use_gz:
            content = gzip.compress(content, compresslevel=5)
        self.send_response(200)
        self.send_security_headers()
        self.send_header('Content-Type', content_type)
        if route_path.endswith('.html') or route_path.endswith('.css') or route_path == '/sw.js':
            self.send_header('Cache-Control', 'no-cache')
        else:
            self.send_header('Cache-Control', 'public, max-age=3600')
        if use_gz:
            self.send_header('Content-Encoding', 'gzip')
            self.send_header('Vary', 'Accept-Encoding')
        self.send_header('Content-Length', str(len(content)))
        self.end_headers()
        if not head_only:
            self.wfile.write(content)

    def read_json_body(self, strict=True):
        length = int(self.headers.get('Content-Length', 0) or 0)
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise PayloadTooLargeError()
        raw = self.rfile.read(length).decode('utf-8', errors='replace')
        if not raw.strip():
            return {}
        try:
            parsed = json.loads(raw, parse_constant=lambda _: 0.0)
        except Exception:
            if strict:
                raise ValueError('JSON inválido')
            return {}
        if not isinstance(parsed, dict):
            if strict:
                raise ValueError('Se esperaba un objeto JSON')
            return {}
        return parsed

    def get_base_url(self, conn=None):
        cfg = load_config(conn)
        if cfg.get('PUBLIC_BASE_URL'):
            return cfg['PUBLIC_BASE_URL'].rstrip('/')
        host = self.headers.get('Host') or f'localhost:{PORT}'
        proto = self.headers.get('X-Forwarded-Proto', 'http')
        return f"{proto}://{host}"

    def get_session_context(self, conn):
        auth = self.headers.get('Authorization', '')
        token = auth[7:].strip() if auth.startswith('Bearer ') else ''
        if not token or len(token) > 128:
            return None, None
        row = conn.execute(
            '''SELECT u.*, s.scope AS session_scope, s.expires_at AS session_expires_at
               FROM sessions s
               JOIN users u ON u.id = s.user_id
               WHERE s.token = ?''',
            (token,)
        ).fetchone()
        if not row:
            return None, None
        try:
            exp_dt = datetime.fromisoformat(row['session_expires_at'])
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if exp_dt <= utc_now():
                conn.execute('DELETE FROM sessions WHERE token = ?', (token,))
                conn.commit()
                return None, None
        except Exception:
            pass
        scope = row['session_scope'] if 'session_scope' in row.keys() and row['session_scope'] else 'owner'
        return row, scope

    def get_current_user(self, conn):
        user, _ = self.get_session_context(conn)
        return user

    def require_active_user(self, conn, owner_only=False):
        user, scope = self.get_session_context(conn)
        if not user:
            self.send_json(401, {'error': 'Sesión expirada o no iniciada.'})
            return None, None
        if owner_only and scope == 'staff' and user['role'] != 'admin':
            self.send_json(403, {'error': 'Acción exclusiva para el titular del comercio (Modo Empleado activo).'})
            return None, None
        status, _, _, _ = compute_subscription_info(user)
        if status != 'active':
            self.send_json(402, {'error': 'Tu periodo activo finalizó. Abona $10.000 por 3 meses para continuar.'})
            return None, None
        return user, scope

    def check_global_shield(self, path: str) -> bool:
        ip = self.get_client_ip()
        if path.startswith('/api/'):
            if not SHIELD.check_rate('api_global', ip, limit=180, window_sec=60):
                self.send_json(429, {'error': 'Demasiadas solicitudes simultáneas desde tu red. Aguarda unos segundos.'})
                return False
        return True

    def serve_og_image(self, slug: str, head_only: bool = False):
        conn = get_db()
        try:
            prof = conn.execute('SELECT user_id, logo_data_url FROM store_profiles WHERE lower(slug) = ?', (slug,)).fetchone()
            src = (prof['logo_data_url'] if prof else '') or ''
            if prof and not src:
                pr = conn.execute("SELECT image_url FROM products WHERE user_id = ? AND image_url LIKE ? LIMIT 1", (prof['user_id'], 'data:image/%')).fetchone()
                src = (pr['image_url'] if pr else '') or ''
        finally:
            conn.close()
        m = re.match(r'^data:(image/(?:png|jpeg|jpg|webp));base64,(.+)$', src, re.S)
        if not m:
            self.serve_static_allowlisted('/icon.svg', head_only=head_only)
            return
        try:
            raw = base64.b64decode(m.group(2))
        except Exception:
            self.send_json(404, {'error': 'Imagen no disponible'})
            return
        self.send_response(200)
        self.send_security_headers()
        self.send_header('Content-Type', m.group(1).replace('jpg', 'jpeg'))
        self.send_header('Cache-Control', 'public, max-age=3600')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        if not head_only:
            self.wfile.write(raw)

    def do_HEAD(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ('/api/health', '/api/ping'):
            self.send_response(200)
            self.send_security_headers()
            self.end_headers()
            return
        if path.startswith('/og/') and path.endswith('.jpg'):
            slug = re.sub(r'[^a-z0-9\-]', '', path[4:-4].lower())[:64]
            self.serve_og_image(slug, head_only=True)
            return
        if path in ('/', ''):
            path = '/index.html'
        elif path in ('/control', '/admin'):
            path = '/admin.html'
        elif path == '/seguimiento':
            path = '/seguimiento.html'
        elif path == '/tienda' or path.startswith('/tienda/'):
            path = '/tienda.html'
        self.serve_static_allowlisted(path, head_only=True)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if not self.check_global_shield(path):
            return

        if path == '/api/ping':
            self.send_json(200, {'ok': True, 'pong': True, 'ts': int(time.time())})
            return

        if path == '/api/health':
            conn = get_db()
            try:
                cfg = load_config(conn)
                trial_days = int(cfg.get('TRIAL_DAYS') or DEFAULT_TRIAL_DAYS)
                self.send_json(200, {
                    'ok': True,
                    'version': '12.0-logistics',
                    'build_id': APP_BUILD_ID,
                    'database': 'postgresql' if IS_POSTGRES else 'sqlite',
                    'db_provider': detect_db_provider(),
                    'mp_platform_configured': bool(cfg.get('PLATFORM_MP_ACCESS_TOKEN') or cfg.get('PLATFORM_MP_PAY_LINK')),
                    'smtp_configured': bool(cfg.get('SMTP_HOST') and cfg.get('SMTP_USER') and cfg.get('SMTP_PASS')),
                    'google_client_id': (cfg.get('GOOGLE_CLIENT_ID') or '').strip(),
                    'google_auth_enabled': bool((cfg.get('GOOGLE_CLIENT_ID') or '').strip()),
                    'totp_enabled': cfg.get('ADMIN_TOTP_ENABLED') == '1',
                    'last_auto_backup_at': cfg.get('LAST_AUTO_BACKUP_AT', ''),
                    'subscription_price': SUBSCRIPTION_PRICE,
                    'subscription_days': SUBSCRIPTION_DAYS,
                    'trial_days': trial_days
                })
            finally:
                conn.close()
            return

        if path == '/api/auth/me':
            conn = get_db()
            try:
                user, scope = self.get_session_context(conn)
                if not user:
                    self.send_json(401, {'error': 'No autenticado'})
                    return
                status, days_left, exp_str, is_trial = compute_subscription_info(user)
                self.send_json(200, {
                    'user': {
                        'id': user['id'],
                        'email': user['email'],
                        'role': user['role'],
                        'scope': scope,
                        'store_name': user['store_name'],
                        'subscription_status': status,
                        'is_trial': is_trial,
                        'days_left': days_left,
                        'subscription_expires_at': exp_str,
                        'has_recovery_pin': bool(user['recovery_pin_hash'])
                    }
                })
            finally:
                conn.close()
            return

        if path == '/api/subscription/callback':
            query = parse_qs(parsed.query)
            payment_id = query.get('payment_id', [None])[0] or query.get('collection_id', [None])[0]
            ext_ref = query.get('external_reference', [''])[0]
            conn = get_db()
            try:
                cfg = load_config(conn)
                token = cfg.get('PLATFORM_MP_ACCESS_TOKEN', '')
                activated = False
                if payment_id and token and payment_id != 'null':
                    try:
                        code, pdata = mp_api_request('GET', f'/v1/payments/{payment_id}', token)
                        if code == 200 and pdata.get('status') == 'approved':
                            ref = pdata.get('external_reference') or ext_ref
                            if ref.startswith('sub_user_') and float(pdata.get('transaction_amount', 0)) >= SUBSCRIPTION_PRICE:
                                uid = int(ref.replace('sub_user_', ''))
                                activated = activate_user_subscription(conn, uid, payment_id, pdata.get('transaction_amount', SUBSCRIPTION_PRICE), pdata)
                    except Exception as e:
                        print("Callback verification error:", e)
            finally:
                conn.close()

            target = '/?sub=activated' if activated else '/?sub=pending'
            self.send_response(302)
            self.send_security_headers()
            self.send_header('Location', target)
            self.end_headers()
            return

        if path == '/api/store/bootstrap':
            conn = get_db()
            try:
                user, scope = self.require_active_user(conn)
                if not user:
                    return
                is_staff = (scope == 'staff' and user['role'] != 'admin')
                profile = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                products = conn.execute('SELECT * FROM products WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()
                customers = conn.execute('SELECT * FROM customers WHERE user_id = ? ORDER BY orders_count DESC, created_at DESC', (user['id'],)).fetchall()
                orders = conn.execute('SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC LIMIT 300', (user['id'],)).fetchall()
                expenses = conn.execute('SELECT * FROM expenses WHERE user_id = ? ORDER BY expense_date DESC, created_at DESC LIMIT 300', (user['id'],)).fetchall()
                waitlist_rows = conn.execute('SELECT * FROM stock_waitlist WHERE user_id = ? ORDER BY created_at DESC LIMIT 200', (user['id'],)).fetchall()
                abandoned_rows = conn.execute('SELECT * FROM abandoned_carts WHERE user_id = ? ORDER BY updated_at DESC LIMIT 100', (user['id'],)).fetchall()

                prof_dict = sanitize_profile_for_client(profile, conn, is_staff=is_staff)
                prods_list = [slim_product_for_client(dict(p)) for p in products]
                unread_rows = conn.execute(
                    "SELECT order_id, COUNT(*) AS cnt FROM order_messages WHERE user_id = ? AND sender_role = 'buyer' AND read_by_merchant = 0 GROUP BY order_id",
                    (user['id'],)
                ).fetchall()
                unread_map = {r['order_id']: int(r['cnt'] or 0) for r in unread_rows}
                orders_list = []
                for o in orders:
                    od = slim_order_for_client(dict(o), conn)
                    od['unread_chat_count'] = unread_map.get(od['id'], 0)
                    orders_list.append(od)
                expenses_list = [dict(e) for e in expenses]
                waitlist_list = [dict(w) for w in waitlist_rows]
                abandoned_list = [dict(a) for a in abandoned_rows]

                if is_staff:
                    for p in prods_list:
                        p['cost_price'] = 0
                    for o in orders_list:
                        o['total_cost'] = 0
                        o['net_profit'] = 0
                    expenses_list = []

                self.send_json(200, {
                    'scope': scope,
                    'profile': prof_dict,
                    'products': prods_list,
                    'customers': [dict(c) for c in customers],
                    'orders': orders_list,
                    'expenses': expenses_list,
                    'waitlist': waitlist_list,
                    'abandoned_carts': abandoned_list
                })
            finally:
                conn.close()
            return

        # Chat interno del pedido (Dueño/Despachante)
        if path.startswith('/api/orders/') and path.endswith('/messages'):
            order_id = path.split('/')[3]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                order = conn.execute('SELECT id, tracking_code, folio_number, customer_name FROM orders WHERE id = ? AND user_id = ?', (order_id, user['id'])).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                conn.execute("UPDATE order_messages SET read_by_merchant = 1 WHERE order_id = ? AND user_id = ? AND sender_role = 'buyer'", (order_id, user['id']))
                conn.commit()
                msgs = conn.execute('SELECT * FROM order_messages WHERE order_id = ? ORDER BY created_at ASC LIMIT 200', (order_id,)).fetchall()
                self.send_json(200, {'ok': True, 'messages': [dict(m) for m in msgs]})
            finally:
                conn.close()
            return

        if path == '/api/orders/poll-payments':
            conn = get_db()
            try:
                user, scope = self.require_active_user(conn)
                if not user:
                    return
                is_staff = (scope == 'staff' and user['role'] != 'admin')
                profile = conn.execute('SELECT mp_access_token FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                mp_token = decrypt_secret(profile['mp_access_token'], conn) if profile else ''
                newly_paid_ids = []

                # Si tiene MP conectado, consulta pagos recientes aprobados en MP para pedidos pendientes con link
                if mp_token:
                    pendings = conn.execute(
                        "SELECT id, total, timeline_json FROM orders WHERE user_id = ? AND payment_status = 'pending' AND mp_payment_link != '' ORDER BY created_at DESC LIMIT 6",
                        (user['id'],)
                    ).fetchall()
                    if pendings:
                        try:
                            _, res = mp_api_request('GET', '/v1/payments/search?sort=date_created&criteria=desc&limit=15&status=approved', mp_token)
                            approved_by_ref = {}
                            for p in (res.get('results') or []):
                                ref = str(p.get('external_reference') or '')
                                if ref.startswith('order_'):
                                    approved_by_ref[ref[6:]] = p
                            for po in pendings:
                                if po['id'] in approved_by_ref:
                                    pay_obj = approved_by_ref[po['id']]
                                    if is_valid_order_mp_payment(conn, po, pay_obj, pay_obj.get('id', '')):
                                        new_tl = append_timeline_event(po['timeline_json'], 'paid', 'Pago acreditado automáticamente por Mercado Pago', f"Operación #{pay_obj.get('id', '')}")
                                        conn.execute(
                                            "UPDATE orders SET payment_status = 'paid', mp_payment_id = ?, timeline_json = ? WHERE id = ?",
                                            (str(pay_obj.get('id', '')), new_tl, po['id'])
                                        )
                                        newly_paid_ids.append(po['id'])
                                        notify_order_realtime(po['tracking_code'])
                                        send_web_push_async(
                                            user_id=user['id'],
                                            title=f"⚡ Pago Aprobado #{po['order_number']}",
                                            body=f"{po['customer_name'] or 'Cliente'} abonó ${float(po['total'] or 0):.2f} por Mercado Pago. Priorizado en Despacho.",
                                            url='/?tab=dispatches',
                                            tag=f"paid-{po['id']}"
                                        )
                                        if po['tracking_code']:
                                            send_web_push_async(
                                                tracking_code=po['tracking_code'],
                                                title=f"✅ ¡Pago confirmado! Pedido #{po['order_number']}",
                                                body="Tu pago fue verificado y tu pedido pasó a despacho prioritario.",
                                                url=f"/seguimiento.html?code={po['tracking_code']}",
                                                tag=f"buyer-paid-{po['id']}"
                                            )
                            if newly_paid_ids:
                                conn.commit()
                        except Exception:
                            pass

                recent_orders = conn.execute(
                    'SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC LIMIT 60',
                    (user['id'],)
                ).fetchall()
                unread_rows = conn.execute(
                    "SELECT order_id, COUNT(*) AS cnt FROM order_messages WHERE user_id = ? AND sender_role = 'buyer' AND read_by_merchant = 0 GROUP BY order_id",
                    (user['id'],)
                ).fetchall()
                unread_map = {r['order_id']: int(r['cnt'] or 0) for r in unread_rows}
                out_orders = []
                for o in recent_orders:
                    od = slim_order_for_client(dict(o), conn)
                    od['unread_chat_count'] = unread_map.get(od['id'], 0)
                    if is_staff:
                        od['total_cost'] = 0
                        od['net_profit'] = 0
                    out_orders.append(od)
                self.send_json(200, {'orders': out_orders, 'newly_paid_ids': newly_paid_ids})
            finally:
                conn.close()
            return

        if path == '/api/store/backup':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                profile = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                products = conn.execute('SELECT * FROM products WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()
                customers = conn.execute('SELECT * FROM customers WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()
                orders = conn.execute('SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()
                expenses = conn.execute('SELECT * FROM expenses WHERE user_id = ? ORDER BY expense_date DESC', (user['id'],)).fetchall()
                self.send_json(200, {
                    'backup_version': '5.0',
                    'exported_at': utc_now().isoformat(),
                    'store': sanitize_profile_for_client(profile, conn, is_staff=True),
                    'products': [dict(p) for p in products],
                    'customers': [dict(c) for c in customers],
                    'orders': [dict(o) for o in orders],
                    'expenses': [dict(e) for e in expenses]
                })
            finally:
                conn.close()
            return

        if path.startswith('/api/orders/') and path.endswith('/check-payment'):
            order_id = path.split('/')[3]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                order = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (order_id, user['id'])).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                if order['payment_status'] == 'paid':
                    self.send_json(200, {'paid': True, 'order': dict(order)})
                    return
                profile = conn.execute('SELECT mp_access_token FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                mp_token = decrypt_secret(profile['mp_access_token'], conn) if profile else ''
                if not mp_token:
                    self.send_json(400, {'error': 'Configura tu Access Token de Mercado Pago en Cobros MP.'})
                    return

                try:
                    _, res = mp_api_request('GET', f'/v1/payments/search?external_reference=order_{order_id}&status=approved', mp_token)
                    results = res.get('results', [])
                    if results:
                        p = results[0]
                        if is_valid_order_mp_payment(conn, order, p, p.get('id', '')):
                            new_tl = append_timeline_event(order['timeline_json'], 'paid', 'Pago verificado en Mercado Pago', f"Operación #{p.get('id', '')}")
                            conn.execute(
                                "UPDATE orders SET payment_status = 'paid', mp_payment_id = ?, timeline_json = ? WHERE id = ?",
                                (str(p.get('id', '')), new_tl, order_id)
                            )
                            conn.commit()
                            updated = conn.execute('SELECT * FROM orders WHERE id = ?', (order_id,)).fetchone()
                            if updated:
                                notify_order_realtime(updated['tracking_code'])
                            self.send_json(200, {'paid': True, 'order': dict(updated), 'payment': p})
                            return
                except Exception as e:
                    self.send_json(502, {'error': f'Error consultando Mercado Pago: {str(e)}'})
                    return

                self.send_json(200, {'paid': False, 'order': dict(order)})
            finally:
                conn.close()
            return

        if path == '/api/mp/check-payments':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                profile = conn.execute('SELECT mp_access_token FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                token = decrypt_secret(profile['mp_access_token'], conn) if profile else ''
                if not token:
                    self.send_json(400, {'error': 'Token de Mercado Pago requerido'})
                    return
                try:
                    _, data = mp_api_request('GET', '/v1/payments/search?sort=date_created&criteria=desc&limit=10&status=approved', token)
                    self.send_json(200, data)
                except urllib.error.HTTPError as e:
                    self.send_json(e.code, {'error': e.read().decode('utf-8', errors='ignore')})
                except Exception as e:
                    self.send_json(500, {'error': str(e)})
            finally:
                conn.close()
            return

        if path == '/api/push/vapid-public-key':
            conn = get_db()
            try:
                pub, _ = get_or_create_vapid_keys(conn)
                self.send_json(200, {'ok': bool(pub), 'publicKey': pub})
            finally:
                conn.close()
            return

        if path == '/api/public/correo-argentino/agencies':
            query = parse_qs(parsed.query)
            prov_q = (query.get('province', [''])[0] or '').strip()
            city_q = (query.get('city', [''])[0] or '').strip()
            raw_q = (query.get('q', [''])[0] or '').strip()
            q_search = slugify(raw_q).replace('-', ' ') if raw_q else ''
            cp_q = extract_ar_cp_number((query.get('cp', [''])[0] or '').strip())
            slug_q = re.sub(r'[^a-z0-9\-]', '', (query.get('slug', [''])[0] or '').strip().lower())[:64]
            ca_u, ca_p, ca_agr = '', '', ''
            if slug_q:
                conn = get_db()
                try:
                    sp = conn.execute('SELECT ca_api_user, ca_api_pass, ca_agreement FROM store_profiles WHERE lower(slug) = ?', (slug_q,)).fetchone()
                    if sp:
                        ca_u = (sp['ca_api_user'] or '').strip()
                        ca_p = decrypt_secret(sp['ca_api_pass'] or '', conn).strip()
                        ca_agr = (sp['ca_agreement'] or '').strip()
                finally:
                    conn.close()
            src, ags = fetch_micorreo_agencies(prov_q, ca_u, ca_p, ca_agr)
            out_ags = list(ags)
            _, prov_code = normalize_ar_province(prov_q)
            if src != 'micorreo_live' and prov_code and (cp_q >= 1000 or city_q or raw_q):
                live_web = fetch_correo_web_official_agencies(prov_code, cp_q, city_q, raw_q)
                if live_web:
                    src = 'correo_argentino_oficial'
                    out_ags = live_web
            if q_search and src != 'correo_argentino_oficial':
                terms = [t for t in q_search.split() if t]
                out_ags = [
                    a for a in out_ags
                    if all(
                        t in slugify(f"{a.get('name','')} {a.get('address','')} {a.get('city','')} {a.get('cp','')} {a.get('province','')}").replace('-', ' ')
                        for t in terms
                    )
                ]
            if cp_q >= 1000:
                out_ags.sort(key=lambda a: (0 if a.get('official_live') else 1, abs(extract_ar_cp_number(a.get('cp', '')) - cp_q) if extract_ar_cp_number(a.get('cp', '')) >= 1000 else 99999, a.get('city', '')))
            self.send_json(200, {
                'source': src,
                'total': len(out_ags),
                'provinces': [{'code': c, 'name': n} for c, n, _ in AR_PROVINCES],
                'agencies': out_ags
            })
            return

        if path.startswith('/api/public/track/') and path.endswith('/stream'):
            ip = self.get_client_ip()
            if not SHIELD.check_rate('pub_track_sse', ip, limit=40, window_sec=60):
                self.send_json(429, {'error': 'Demasiadas conexiones en vivo.'})
                return
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[4].strip().upper())[:24]
            self.send_response(200)
            self.send_security_headers()
            self.send_header('Content-Type', 'text/event-stream; charset=utf-8')
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('Connection', 'keep-alive')
            self.send_header('X-Accel-Buffering', 'no')
            self.end_headers()
            ev = threading.Event()
            with _ORDER_SSE_LOCK:
                _ORDER_SSE_WAITERS.setdefault(tcode, []).append(ev)
            try:
                self.wfile.write(f"retry: 3000\nevent: connected\ndata: {json.dumps({'code': tcode})}\n\n".encode('utf-8'))
                self.wfile.flush()
                triggered = ev.wait(timeout=20.0)
                if triggered:
                    self.wfile.write(f"event: update\ndata: {json.dumps({'code': tcode, 'at': utc_now().isoformat()})}\n\n".encode('utf-8'))
                else:
                    self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
            except Exception:
                pass
            finally:
                with _ORDER_SSE_LOCK:
                    lst = _ORDER_SSE_WAITERS.get(tcode)
                    if lst and ev in lst:
                        lst.remove(ev)
                    if lst is not None and not lst:
                        _ORDER_SSE_WAITERS.pop(tcode, None)
            return

        # Chat interno público del cliente por tracking_code
        if path.startswith('/api/public/track/') and path.endswith('/messages'):
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[4].strip().upper())[:24]
            conn = get_db()
            try:
                order = conn.execute('SELECT id, user_id, tracking_code FROM orders WHERE tracking_code = ?', (tcode,)).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                conn.execute("UPDATE order_messages SET read_by_buyer = 1 WHERE order_id = ? AND sender_role = 'merchant'", (order['id'],))
                conn.commit()
                msgs = conn.execute('SELECT id, sender_role, sender_name, message, created_at FROM order_messages WHERE order_id = ? ORDER BY created_at ASC LIMIT 200', (order['id'],)).fetchall()
                self.send_json(200, {'ok': True, 'messages': [dict(m) for m in msgs]})
            finally:
                conn.close()
            return

        if path.startswith('/api/public/track/'):
            ip = self.get_client_ip()
            if not SHIELD.check_rate('pub_track_get', ip, limit=30, window_sec=60):
                self.send_json(429, {'error': 'Demasiadas consultas de seguimiento. Aguarda unos segundos.'})
                return
            tracking_code = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[-1].strip().upper())[:24]
            query = parse_qs(parsed.query)
            ret_payment_id = (query.get('payment_id', [None])[0] or query.get('collection_id', [None])[0] or '').strip()
            conn = get_db()
            try:
                order = conn.execute('SELECT * FROM orders WHERE tracking_code = ?', (tracking_code,)).fetchone()
                if not order:
                    SHIELD.check_rate('pub_track_404', ip, limit=12, window_sec=60)
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                profile_full = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (order['user_id'],)).fetchone()

                # Verificación automática instantánea al volver el cliente desde Mercado Pago (pedido o envío independiente)
                if ret_payment_id and ret_payment_id != 'null' and profile_full:
                    mp_tok = decrypt_secret(profile_full['mp_access_token'], conn)
                    if mp_tok:
                        try:
                            c_mp, pdata = mp_api_request('GET', f'/v1/payments/{ret_payment_id}', mp_tok)
                            if c_mp == 200 and pdata.get('status') == 'approved':
                                ext_ref = str(pdata.get('external_reference') or '')
                                if ext_ref == f"ship_{order['id']}" and (order['shipping_payment_status'] if 'shipping_payment_status' in order.keys() else 'included') == 'pending':
                                    ship_needed = float(order['shipping_cost'] or 0)
                                    paid_amt = float(pdata.get('transaction_amount') or 0)
                                    if paid_amt + 1.0 >= ship_needed:
                                        new_tl = append_timeline_event(order['timeline_json'], 'shipping_paid', 'Envío abonado y verificado por Mercado Pago', f"Operación #{ret_payment_id} · Despacho habilitado")
                                        conn.execute(
                                            "UPDATE orders SET shipping_payment_status = 'paid', shipping_mp_payment_id = ?, timeline_json = ? WHERE id = ?",
                                            (str(ret_payment_id), new_tl, order['id'])
                                        )
                                        conn.commit()
                                        notify_order_realtime(order['tracking_code'])
                                        send_web_push_async(user_id=order['user_id'], title=f"🟢 ¡Envío Abonado! {order['folio_number']}", body=f"{order['customer_name']} abonó el envío. Despacho habilitado.", url='/index.html', tag=f"vf-ship-{order['id']}")
                                        order = conn.execute('SELECT * FROM orders WHERE id = ?', (order['id'],)).fetchone()
                                elif order['payment_status'] != 'paid' and is_valid_order_mp_payment(conn, order, pdata, ret_payment_id):
                                    new_tl = append_timeline_event(order['timeline_json'], 'paid', 'Pago confirmado automáticamente por Mercado Pago', f"Operación #{ret_payment_id}")
                                    conn.execute(
                                        "UPDATE orders SET payment_status = 'paid', mp_payment_id = ?, timeline_json = ? WHERE id = ?",
                                        (str(ret_payment_id), new_tl, order['id'])
                                    )
                                    conn.commit()
                                    notify_order_realtime(order['tracking_code'])
                                    order = conn.execute('SELECT * FROM orders WHERE id = ?', (order['id'],)).fetchone()
                        except Exception:
                            pass

                profile = conn.execute(
                    '''SELECT name, slug, store_icon, logo_data_url, app_palette, custom_color,
                              phone, address, instagram, receipt_footer_message,
                              currency_symbol, currency_code, bank_alias, bank_holder, external_pay_link,
                              tax_label, shipping_flat_rate, shipping_branch_rate, free_shipping_min, allow_pickup
                       FROM store_profiles WHERE user_id = ?''',
                    (order['user_id'],)
                ).fetchone()
                store_out = dict(profile) if profile else {}
                store_out['mp_enabled'] = bool(decrypt_secret(profile_full['mp_access_token'], conn)) if profile_full else False
                store_out['ca_connected'] = bool(profile_full and (profile_full['ca_api_user'] or '').strip() and decrypt_secret(profile_full['ca_api_pass'] or '', conn).strip())
                ca_val_pub = validate_correo_argentino_7(dict(order))
                raw_em = (order['customer_email'] or '').strip() if 'customer_email' in order.keys() else ''
                masked_em = (raw_em[:2] + '***@' + raw_em.split('@', 1)[1]) if '@' in raw_em else ''
                try:
                    tl = json.loads(order['timeline_json'] or '[]')
                except Exception:
                    tl = []
                if not tl:
                    tl = [{'status': 'created', 'title': 'Pedido registrado', 'detail': f"Folio {order['folio_number']}", 'at': order['created_at']}]

                self.send_json(200, {
                    'order': {
                        'tracking_code': order['tracking_code'],
                        'folio_number': order['folio_number'],
                        'customer_name': order['customer_name'],
                        'customer_email_masked': masked_em,
                        'has_email': bool(raw_em and '@' in raw_em),
                        'ca_validation': {'ok': ca_val_pub['ok'], 'missing': ca_val_pub['missing'], 'score': ca_val_pub['score']},
                        'customer_address': order['customer_address'],
                        'customer_postal_code': order['customer_postal_code'] or '',
                        'customer_city': order['customer_city'] or '',
                        'customer_province': order['customer_province'] or '',
                        'branch_name': order['branch_name'] or '',
                        'items': json.loads(order['items_json']),
                        'subtotal': order['subtotal'],
                        'discount_amount': order['discount_amount'],
                        'discount_label': order['discount_label'],
                        'shipping_cost': order['shipping_cost'] or 0,
                        'shipping_payment_status': (order['shipping_payment_status'] or 'included') if 'shipping_payment_status' in order.keys() else 'included',
                        'shipping_mp_payment_link': (order['shipping_mp_payment_link'] or '') if 'shipping_mp_payment_link' in order.keys() else '',
                        'shipping_mp_payment_id': (order['shipping_mp_payment_id'] or '') if 'shipping_mp_payment_id' in order.keys() else '',
                        'dispatch_gate': compute_dispatch_gate(dict(order)),
                        'tax_amount': order['tax_amount'] or 0,
                        'total': order['total'],
                        'payment_status': order['payment_status'],
                        'payment_method': order['payment_method'] or 'mercadopago',
                        'mp_payment_link': order['mp_payment_link'],
                        'has_transfer_proof': bool(order['transfer_proof_url']),
                        'transfer_reference': order['transfer_reference'] or '',
                        'delivery_method': order['delivery_method'] or 'delivery',
                        'dispatch_status': order['dispatch_status'],
                        'shipping_carrier': order['shipping_carrier'],
                        'shipping_tracking': order['shipping_tracking'],
                        'has_packing_photo': bool(order['packing_photo_url'] if 'packing_photo_url' in order.keys() else ''),
                        'packing_photo_media_url': (
                            f"/api/public/media/packing/{order['tracking_code']}?v={hashlib.sha1((order['packing_photo_url'] or '').encode('ascii', errors='ignore')).hexdigest()[:10]}"
                            if ('packing_photo_url' in order.keys() and (order['packing_photo_url'] or '').startswith('data:image/')) else ''
                        ),
                        'has_open_packing_photo': bool(order['packing_open_photo_url'] if 'packing_open_photo_url' in order.keys() else ''),
                        'packing_open_photo_media_url': (
                            f"/api/public/media/packing-open/{order['tracking_code']}?v={hashlib.sha1((order['packing_open_photo_url'] or '').encode('ascii', errors='ignore')).hexdigest()[:10]}"
                            if ('packing_open_photo_url' in order.keys() and (order['packing_open_photo_url'] or '').startswith('data:image/')) else ''
                        ),
                        'pack_checked_count': int(order['pack_checked_count'] or 0) if 'pack_checked_count' in order.keys() else 0,
                        'pack_total_count': int(order['pack_total_count'] or 0) if 'pack_total_count' in order.keys() else 0,
                        'branch_arrived_at': (order['branch_arrived_at'] or '') if 'branch_arrived_at' in order.keys() else '',
                        'fiscal_invoice': (
                            dict(conn.execute('SELECT id, cbte_tipo, pto_vta, cbte_nro, cae, cae_vto, qr_url, status FROM fiscal_invoices WHERE id = ?', (order['fiscal_invoice_id'],)).fetchone() or {})
                            if ('fiscal_invoice_id' in order.keys() and order['fiscal_invoice_id']) else None
                        ),
                        'requires_phone_last4': len(re.sub(r'\D', '', order['customer_phone'] or '')) >= 4,
                        'timeline': tl,
                        'notes': order['notes'],
                        'created_at': order['created_at']
                    },
                    'store': store_out
                })
            finally:
                conn.close()
            return

        # Endpoint binario optimizado para foto real del contenido abierto (anti-reclamos)
        if path.startswith('/api/public/media/packing-open/'):
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[5].strip().upper())[:24]
            conn = get_db()
            try:
                orow = conn.execute('SELECT packing_open_photo_url FROM orders WHERE tracking_code = ?', (tcode,)).fetchone()
            finally:
                conn.close()
            src = (orow['packing_open_photo_url'] if orow and 'packing_open_photo_url' in orow.keys() else '') or ''
            m = re.match(r'^data:(image/(?:png|jpeg|jpg|webp));base64,(.+)$', src, re.S)
            if not m:
                self.send_json(404, {'error': 'Foto de contenido no disponible'})
                return
            etag = f'"{hashlib.sha1(src.encode("ascii", errors="ignore")).hexdigest()[:16]}"'
            if (self.headers.get('If-None-Match') or '').strip() == etag:
                self.send_response(304)
                self.send_security_headers()
                self.send_header('ETag', etag)
                self.send_header('Cache-Control', 'public, max-age=86400')
                self.end_headers()
                return
            raw = base64.b64decode(m.group(2))
            self.send_response(200)
            self.send_security_headers()
            self.send_header('Content-Type', m.group(1).replace('jpg', 'jpeg'))
            self.send_header('ETag', etag)
            self.send_header('Cache-Control', 'public, max-age=86400')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        # Endpoint binario optimizado para foto real del paquete empacado
        if path.startswith('/api/public/media/packing/'):
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[5].strip().upper())[:24]
            conn = get_db()
            try:
                orow = conn.execute('SELECT packing_photo_url FROM orders WHERE tracking_code = ?', (tcode,)).fetchone()
            finally:
                conn.close()
            src = (orow['packing_photo_url'] if orow and 'packing_photo_url' in orow.keys() else '') or ''
            m = re.match(r'^data:(image/(?:png|jpeg|jpg|webp));base64,(.+)$', src, re.S)
            if not m:
                self.send_json(404, {'error': 'Foto de empaque no disponible'})
                return
            etag = f'"{hashlib.sha1(src.encode("ascii", errors="ignore")).hexdigest()[:16]}"'
            if (self.headers.get('If-None-Match') or '').strip() == etag:
                self.send_response(304)
                self.send_security_headers()
                self.send_header('ETag', etag)
                self.send_header('Cache-Control', 'public, max-age=86400')
                self.end_headers()
                return
            raw = base64.b64decode(m.group(2))
            self.send_response(200)
            self.send_security_headers()
            self.send_header('Content-Type', m.group(1).replace('jpg', 'jpeg'))
            self.send_header('ETag', etag)
            self.send_header('Cache-Control', 'public, max-age=86400')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        # Endpoint binario firmado con HMAC para comprobante de transferencia (cero Base64 en bootstrap)
        if path.startswith('/api/media/order-proof/'):
            oid = re.sub(r'[^a-zA-Z0-9_\-]', '', path.split('/')[4])[:48]
            sig = (query.get('sig') or [''])[0].strip()
            conn = get_db()
            try:
                orow = conn.execute('SELECT id, user_id, transfer_proof_url FROM orders WHERE id = ?', (oid,)).fetchone()
                expected = sign_order_proof_sig(oid, orow['user_id'], conn) if orow else ''
            finally:
                conn.close()
            if not orow or not sig or not hmac.compare_digest(sig, expected):
                self.send_json(403, {'error': 'Firma de comprobante inválida'})
                return
            src = (orow['transfer_proof_url'] or '')
            m = re.match(r'^data:(image/(?:png|jpeg|jpg|webp));base64,(.+)$', src, re.S)
            if not m:
                self.send_json(404, {'error': 'Comprobante no disponible'})
                return
            etag = f'"{hashlib.sha1(src.encode("ascii", errors="ignore")).hexdigest()[:16]}"'
            if (self.headers.get('If-None-Match') or '').strip() == etag:
                self.send_response(304)
                self.send_security_headers()
                self.send_header('ETag', etag)
                self.send_header('Cache-Control', 'private, max-age=3600')
                self.end_headers()
                return
            raw = base64.b64decode(m.group(2))
            self.send_response(200)
            self.send_security_headers()
            self.send_header('Content-Type', m.group(1).replace('jpg', 'jpeg'))
            self.send_header('ETag', etag)
            self.send_header('Cache-Control', 'private, max-age=3600')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        # Endpoint binario optimizado para galería adicional de producto (/api/public/media/product/<pid>/gallery/<idx>)
        if path.startswith('/api/public/media/product/') and '/gallery/' in path:
            parts = path.split('/')
            pid = re.sub(r'[^a-zA-Z0-9_\-]', '', parts[5])[:48] if len(parts) > 5 else ''
            try:
                gidx = int(parts[7]) if len(parts) > 7 else -1
            except Exception:
                gidx = -1
            conn = get_db()
            try:
                prow = conn.execute('SELECT gallery_json FROM products WHERE id = ?', (pid,)).fetchone()
            finally:
                conn.close()
            try:
                gal = json.loads((prow['gallery_json'] if prow else '[]') or '[]')
            except Exception:
                gal = []
            src = gal[gidx] if (0 <= gidx < len(gal) and isinstance(gal[gidx], str)) else ''
            m = re.match(r'^data:(image/(?:png|jpeg|jpg|webp));base64,(.+)$', src, re.S)
            if not m:
                self.send_json(404, {'error': 'Imagen de galería no disponible'})
                return
            etag = f'"{hashlib.sha1(src.encode("ascii", errors="ignore")).hexdigest()[:16]}"'
            if (self.headers.get('If-None-Match') or '').strip() == etag:
                self.send_response(304)
                self.send_security_headers()
                self.send_header('ETag', etag)
                self.send_header('Cache-Control', 'public, max-age=86400')
                self.end_headers()
                return
            raw = base64.b64decode(m.group(2))
            self.send_response(200)
            self.send_security_headers()
            self.send_header('Content-Type', m.group(1).replace('jpg', 'jpeg'))
            self.send_header('ETag', etag)
            self.send_header('Cache-Control', 'public, max-age=86400')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        # Endpoint binario optimizado con ETag y caché HTTP para imágenes de catálogo
        if path.startswith('/api/public/media/product/'):
            pid = re.sub(r'[^a-zA-Z0-9_]', '', path.split('/')[5][:40])
            conn = get_db()
            try:
                prow = conn.execute('SELECT image_url FROM products WHERE id = ?', (pid,)).fetchone()
            finally:
                conn.close()
            src = (prow['image_url'] if prow else '') or ''
            m = re.match(r'^data:(image/(?:png|jpeg|jpg|webp));base64,(.+)$', src, re.S)
            if not m:
                self.send_json(404, {'error': 'Imagen no encontrada'})
                return
            etag = f'"{hashlib.sha1(src.encode("ascii", errors="ignore")).hexdigest()[:16]}"'
            if (self.headers.get('If-None-Match') or '').strip() == etag:
                self.send_response(304)
                self.send_security_headers()
                self.send_header('ETag', etag)
                self.send_header('Cache-Control', 'public, max-age=86400')
                self.end_headers()
                return
            try:
                raw = base64.b64decode(m.group(2))
            except Exception:
                self.send_json(404, {'error': 'Imagen inválida'})
                return
            self.send_response(200)
            self.send_security_headers()
            self.send_header('Content-Type', m.group(1).replace('jpg', 'jpeg'))
            self.send_header('ETag', etag)
            self.send_header('Cache-Control', 'public, max-age=86400')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if path.startswith('/api/public/store/'):
            slug = re.sub(r'[^a-z0-9\-]', '', path.split('/')[4].strip().lower())[:64]
            conn = get_db()
            try:
                profile = conn.execute('SELECT * FROM store_profiles WHERE lower(slug) = ?', (slug,)).fetchone()
                if not profile:
                    self.send_json(404, {'error': 'Tienda no encontrada'})
                    return
                owner = conn.execute('SELECT * FROM users WHERE id = ?', (profile['user_id'],)).fetchone()
                if not owner:
                    self.send_json(404, {'error': 'Tienda no disponible'})
                    return
                status, _, _, _ = compute_subscription_info(owner)
                if status != 'active':
                    self.send_json(403, {'error': 'Este catálogo no se encuentra activo temporalmente.'})
                    return

                products = conn.execute(
                    'SELECT id, name, description, price, compare_price, wholesale_min_qty, wholesale_price, wholesale_tiers_json, category, subcategory, categories_json, weight_grams, stock, min_stock, image_url, gallery_json, variants_json FROM products WHERE user_id = ? ORDER BY category ASC, name ASC',
                    (owner['id'],)
                ).fetchall()
                pub_prods = []
                for p in products:
                    pd = dict(p)
                    img_u = pd.get('image_url') or ''
                    if img_u.startswith('data:image/'):
                        vtag = hashlib.sha1(img_u.encode('ascii', errors='ignore')).hexdigest()[:10]
                        pd['media_url'] = f"/api/public/media/product/{pd['id']}?v={vtag}"
                        pd['image_url'] = pd['media_url']
                    else:
                        pd['media_url'] = img_u
                    try:
                        pd['variants'] = json.loads(pd.get('variants_json') or '[]')
                    except Exception:
                        pd['variants'] = []
                    try:
                        raw_gal = json.loads(pd.get('gallery_json') or '[]')
                        pd['gallery'] = [
                            (f"/api/public/media/product/{pd['id']}/gallery/{gi}?v={hashlib.sha1(g.encode('ascii', errors='ignore')).hexdigest()[:10]}" if isinstance(g, str) and g.startswith('data:image/') else g)
                            for gi, g in enumerate(raw_gal) if isinstance(g, str) and g
                        ] if isinstance(raw_gal, list) else []
                    except Exception:
                        pd['gallery'] = []
                    try:
                        raw_wt = json.loads(pd.get('wholesale_tiers_json') or '[]')
                    except Exception:
                        raw_wt = []
                    wt_clean, _, _ = sanitize_wholesale_tiers(raw_wt, pd.get('wholesale_min_qty') or 0, pd.get('wholesale_price') or 0)
                    pd['wholesale_tiers'] = wt_clean
                    try:
                        raw_pcats = json.loads(pd.get('categories_json') or '[]')
                    except Exception:
                        raw_pcats = []
                    pcats_clean, _, _ = sanitize_product_categories(raw_pcats, pd.get('category') or 'General', pd.get('subcategory') or '')
                    pd['categories'] = pcats_clean
                    del pd['variants_json']
                    del pd['gallery_json']
                    if 'wholesale_tiers_json' in pd:
                        del pd['wholesale_tiers_json']
                    if 'categories_json' in pd:
                        del pd['categories_json']
                    pub_prods.append(pd)

                mp_tok = decrypt_secret(profile['mp_access_token'], conn)
                try:
                    raw_coupons = json.loads(profile['coupons_json'] or '[]')
                    has_coupons = any(
                        c.get('active', True) is not False and (
                            str(c.get('type') or 'pct') in ('free_shipping', '2x1', '3x2', 'referral')
                            or float(c.get('pct') or 0) > 0
                            or float(c.get('amount') or 0) > 0
                        )
                        for c in raw_coupons
                    )
                except Exception:
                    has_coupons = False
                try:
                    pub_categories = json.loads(profile['categories_json'] or '[]') if 'categories_json' in profile.keys() else []
                    if not isinstance(pub_categories, list):
                        pub_categories = []
                except Exception:
                    pub_categories = []

                self.send_json(200, {
                    'store': {
                        'name': profile['name'],
                        'slug': profile['slug'],
                        'store_icon': profile['store_icon'],
                        'logo_data_url': profile['logo_data_url'],
                        'app_palette': profile['app_palette'],
                        'custom_color': profile['custom_color'],
                        'phone': profile['phone'],
                        'address': profile['address'],
                        'origin_province': profile['origin_province'] or '',
                        'instagram': profile['instagram'],
                        'country_code': profile['country_code'] or 'AR',
                        'currency_code': profile['currency_code'] or 'ARS',
                        'currency_symbol': profile['currency_symbol'] or '$',
                        'tax_label': profile['tax_label'] or '',
                        'tax_rate': float(profile['tax_rate'] or 0),
                        'bank_alias': profile['bank_alias'] or '',
                        'bank_holder': profile['bank_holder'] or '',
                        'external_pay_link': profile['external_pay_link'] or '',
                        'cash_on_delivery': bool(profile['cash_on_delivery']),
                        'transfer_discount_pct': float(profile['transfer_discount_pct'] or 0),
                        'auto_promo_type': (profile['auto_promo_type'] or 'none') if 'auto_promo_type' in profile.keys() else 'none',
                        'auto_promo_pct': float(profile['auto_promo_pct'] or 0) if 'auto_promo_pct' in profile.keys() else 0.0,
                        'auto_promo_scope': (profile['auto_promo_scope'] or 'cart_lowest') if 'auto_promo_scope' in profile.keys() else 'cart_lowest',
                        'wholesale_cart_min_qty': int(profile['wholesale_cart_min_qty'] or 0) if 'wholesale_cart_min_qty' in profile.keys() else 0,
                        'wholesale_cart_min_amount': float(profile['wholesale_cart_min_amount'] or 0) if 'wholesale_cart_min_amount' in profile.keys() else 0.0,
                        'has_coupons': has_coupons,
                        'shipping_local_rate': float(profile['shipping_local_rate'] or 0),
                        'shipping_regional_rate': float(profile['shipping_regional_rate'] or 0),
                        'shipping_patagonia_rate': float(profile['shipping_patagonia_rate'] or 0) if 'shipping_patagonia_rate' in profile.keys() else 0.0,
                        'shipping_flat_rate': float(profile['shipping_flat_rate'] or 0),
                        'shipping_branch_rate': float(profile['shipping_branch_rate'] or 0),
                        'free_shipping_min': float(profile['free_shipping_min'] or 0),
                        'allow_pickup': bool(profile['allow_pickup']),
                        'auto_correo_shipping': True if ('auto_correo_shipping' not in profile.keys() or profile['auto_correo_shipping'] is None) else bool(profile['auto_correo_shipping']),
                        'categories': pub_categories,
                        'builder': get_or_init_builder_config(conn, profile['user_id']).get('published') or {},
                        'mp_enabled': bool(mp_tok)
                    },
                    'products': pub_prods
                })
            finally:
                conn.close()
            return

        if path == '/api/admin/overview':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Acceso solo para administrador'})
                    return
                users = conn.execute(
                    '''SELECT u.id, u.email, u.role, u.store_name, u.subscription_status,
                              u.subscription_expires_at, u.is_trial, u.mp_last_payment_id, u.created_at,
                              sp.phone AS store_phone, sp.slug AS store_slug, sp.address AS store_address,
                              sp.instagram AS store_instagram, sp.mp_access_token AS store_mp_tok
                       FROM users u
                       LEFT JOIN store_profiles sp ON sp.user_id = u.id
                       ORDER BY u.id DESC'''
                ).fetchall()

                prod_counts = {
                    r['user_id']: int(r['cnt'])
                    for r in conn.execute('SELECT user_id, COUNT(*) AS cnt FROM products GROUP BY user_id').fetchall()
                }
                ord_stats = {
                    r['user_id']: {'cnt': int(r['cnt']), 'vol': float(r['vol'] or 0)}
                    for r in conn.execute("SELECT user_id, COUNT(*) AS cnt, COALESCE(SUM(total), 0) AS vol FROM orders WHERE dispatch_status != 'cancelled' GROUP BY user_id").fetchall()
                }
                sub_stats = {
                    r['user_id']: {'cnt': int(r['cnt']), 'paid_sum': float(r['paid_sum'] or 0), 'last_at': r['last_at'] or ''}
                    for r in conn.execute('SELECT user_id, COUNT(*) AS cnt, COALESCE(SUM(amount), 0) AS paid_sum, MAX(created_at) AS last_at FROM subscription_payments GROUP BY user_id').fetchall()
                }

                enriched_users = []
                paid_active_count = 0
                courtesy_active_count = 0
                trial_unpaid_count = 0
                expired_unpaid_count = 0

                for u in users:
                    ud = dict(u)
                    ud['has_mp_linked'] = bool(ud.pop('store_mp_tok', ''))
                    st, dleft, _, is_tr = compute_subscription_info(u)
                    comp_st = 'trial' if (st == 'active' and is_tr) else st
                    ud['computed_status'] = comp_st
                    ud['days_left'] = dleft
                    uid = u['id']
                    ud['products_count'] = prod_counts.get(uid, 0)
                    ud['orders_count'] = ord_stats.get(uid, {}).get('cnt', 0)
                    ud['sales_volume'] = ord_stats.get(uid, {}).get('vol', 0.0)
                    s_info = sub_stats.get(uid, {'cnt': 0, 'paid_sum': 0.0, 'last_at': ''})
                    ud['sub_payments_count'] = s_info['cnt']
                    ud['sub_paid_total'] = s_info['paid_sum']
                    ud['last_payment_at'] = s_info['last_at']

                    last_pid = str(u['mp_last_payment_id'] or '')
                    if u['role'] == 'admin':
                        ud['billing_category'] = 'admin'
                    elif comp_st == 'active' and s_info['paid_sum'] > 0 and not last_pid.startswith('courtesy_'):
                        ud['billing_category'] = 'paid_active'
                        paid_active_count += 1
                    elif comp_st == 'active':
                        ud['billing_category'] = 'courtesy_active'
                        courtesy_active_count += 1
                    elif comp_st == 'trial':
                        ud['billing_category'] = 'trial_unpaid'
                        trial_unpaid_count += 1
                    else:
                        ud['billing_category'] = 'expired_unpaid'
                        expired_unpaid_count += 1

                    enriched_users.append(ud)

                payments = conn.execute(
                    '''SELECT sp.*, u.email, u.store_name
                       FROM subscription_payments sp
                       JOIN users u ON u.id = sp.user_id
                       ORDER BY sp.id DESC LIMIT 120'''
                ).fetchall()
                total_sub_rev = sum(float(p['amount'] or 0) for p in payments)
                total_platform_orders = sum(v['cnt'] for v in ord_stats.values())

                cfg = load_config(conn)
                self.send_json(200, {
                    'summary': {
                        'total_merchants': sum(1 for x in enriched_users if x['role'] != 'admin'),
                        'paid_active_count': paid_active_count,
                        'courtesy_active_count': courtesy_active_count,
                        'trial_unpaid_count': trial_unpaid_count,
                        'expired_unpaid_count': expired_unpaid_count,
                        'total_subscription_revenue': total_sub_rev,
                        'total_platform_orders': total_platform_orders
                    },
                    'users': enriched_users,
                    'payments': [dict(p) for p in payments],
                    'config': {
                        'database': 'postgresql' if IS_POSTGRES else 'sqlite',
                        'db_provider': detect_db_provider(),
                        'mp_platform_configured': bool(cfg.get('PLATFORM_MP_ACCESS_TOKEN')),
                        'mp_token_masked': mask_secret(cfg.get('PLATFORM_MP_ACCESS_TOKEN', '')),
                        'platform_mp_pay_link': cfg.get('PLATFORM_MP_PAY_LINK', ''),
                        'public_base_url': cfg.get('PUBLIC_BASE_URL', ''),
                        'trial_days': int(cfg.get('TRIAL_DAYS') or DEFAULT_TRIAL_DAYS),
                        'smtp_host': cfg.get('SMTP_HOST', ''),
                        'smtp_port': int(cfg.get('SMTP_PORT') or 587),
                        'smtp_user': cfg.get('SMTP_USER', ''),
                        'smtp_configured': bool(cfg.get('SMTP_HOST') and cfg.get('SMTP_USER') and cfg.get('SMTP_PASS')),
                        'google_client_id': (cfg.get('GOOGLE_CLIENT_ID') or '').strip(),
                        'totp_enabled': cfg.get('ADMIN_TOTP_ENABLED') == '1',
                        'last_auto_backup_at': cfg.get('LAST_AUTO_BACKUP_AT', '')
                    }
                })
            finally:
                conn.close()
            return

        if path == '/api/admin/platform-backup':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Acceso exclusivo para administrador'})
                    return
                self.send_json(200, build_platform_backup_dict(conn))
            finally:
                conn.close()
            return

        if path == '/api/admin/auto-backups':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Acceso exclusivo para administrador'})
                    return
            finally:
                conn.close()
            bdir = os.path.join(BASE_DIR, 'backups')
            files = []
            if os.path.isdir(bdir):
                for fn in sorted(os.listdir(bdir), reverse=True):
                    if fn.startswith('auto_backup_') and fn.endswith('.json'):
                        fp = os.path.join(bdir, fn)
                        files.append({'filename': fn, 'size': os.path.getsize(fp)})
            self.send_json(200, {'ok': True, 'backups': files})
            return

        if path.startswith('/api/v20/') or (path.startswith('/api/orders/') and path.endswith('/correo-label')):
            v20_ctx = {'get_db': get_db, 'encrypt_secret': encrypt_secret, 'decrypt_secret': decrypt_secret, 'load_config': load_config, 'append_timeline_event': append_timeline_event}
            if handle_v20_get(self, path, parsed, v20_ctx):
                return

        if path.startswith('/api/'):
            self.send_json(404, {'error': 'Ruta API no encontrada'})
            return

        # Imagen Open Graph (logo de la tienda) para vista previa en WhatsApp / redes
        if path.startswith('/og/') and path.endswith('.jpg'):
            slug = re.sub(r'[^a-z0-9\-]', '', path[4:-4].lower())[:64]
            self.serve_og_image(slug, head_only=False)
            return

        if path.startswith('/tienda/') and len(path) > 8:
            slug = re.sub(r'[^a-z0-9\-]', '', path[8:].strip('/').lower())[:64]
            conn = get_db()
            try:
                prof = conn.execute('SELECT name, address, instagram FROM store_profiles WHERE lower(slug) = ?', (slug,)).fetchone()
                base_url = self.get_base_url(conn)
            finally:
                conn.close()
            try:
                with open(os.path.join(BASE_DIR, 'tienda.html'), 'r', encoding='utf-8') as f:
                    page = f.read()
            except Exception:
                self.send_json(404, {'error': 'Recurso no encontrado.'})
                return
            if prof:
                def h(s):
                    return (str(s or '').replace('&', '&amp;').replace('<', '&lt;')
                            .replace('>', '&gt;').replace('"', '&quot;'))
                title = f"{prof['name']} — Tienda Oficial Online"
                desc = 'Mirá el catálogo, comprá en minutos y seguí tu envío en vivo.'
                url = f"{base_url}/tienda/{slug}"
                meta = (
                    f'<title>{h(title)}</title>\n'
                    f'  <meta name="description" content="{h(desc)}">\n'
                    f'  <meta property="og:type" content="website">\n'
                    f'  <meta property="og:title" content="{h(title)}">\n'
                    f'  <meta property="og:description" content="{h(desc)}">\n'
                    f'  <meta property="og:url" content="{h(url)}">\n'
                    f'  <meta property="og:image" content="{h(base_url)}/og/{slug}.jpg">\n'
                    f'  <meta name="twitter:card" content="summary_large_image">'
                )
                page = page.replace('<title>Tienda Oficial Online</title>', meta, 1)
            body_b = page.encode('utf-8')
            self.send_response(200)
            self.send_security_headers()
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('Content-Length', str(len(body_b)))
            self.end_headers()
            self.wfile.write(body_b)
            return

        if path in ('/', ''):
            route = '/index.html'
        elif path in ('/control', '/admin'):
            route = '/admin.html'
        elif path == '/seguimiento':
            route = '/seguimiento.html'
        elif path == '/tienda' or path.startswith('/tienda/'):
            route = '/tienda.html'
        else:
            route = path
        self.serve_static_allowlisted(route)

    def do_POST(self):
        try:
            self._do_POST()
        except (ValueError, TypeError, OverflowError):
            self.send_json(400, {'error': 'Formato de datos o valor numérico inválido.'})

    def _do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        ip = self.get_client_ip()

        if not self.check_global_shield(path):
            return
        if not self.verify_mutation_security(path, require_json_if_body=True):
            return

        try:
            body = self.read_json_body(strict=not path.startswith('/api/webhooks/'))
        except PayloadTooLargeError:
            self.send_json(413, {'error': 'El tamaño de la solicitud supera el límite de seguridad permitido.'})
            return

        if path.startswith('/api/v20/'):
            v20_ctx = {'get_db': get_db, 'encrypt_secret': encrypt_secret, 'decrypt_secret': decrypt_secret, 'load_config': load_config, 'append_timeline_event': append_timeline_event}
            if handle_v20_post(self, path, body, ip, v20_ctx):
                return

        # Enviar código automático de 6 dígitos al correo (Gmail/SMTP) para verificar cuenta nueva (v19)
        if path == '/api/auth/send-verification-code':
            if not SHIELD.check_rate('auth_vcode', ip, limit=5, window_sec=60):
                self.send_json(429, {'error': 'Demasiados códigos solicitados. Esperá un minuto.'})
                return
            email = (body.get('email') or '').strip().lower()[:120]
            store_name = (body.get('store_name') or 'tu tienda').strip()[:80]
            if not email or '@' not in email or '.' not in email.split('@')[-1]:
                self.send_json(400, {'error': 'Ingresá un correo electrónico válido (ej: tunombre@gmail.com).'})
                return
            conn = get_db()
            try:
                if conn.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone():
                    self.send_json(409, {'error': 'Ese correo ya está registrado. Iniciá sesión con tu cuenta.'})
                    return
                cfg = load_config(conn)
                code_6 = f"{secrets.randbelow(900000) + 100000}"
                code_h = hashlib.sha256(f"{email}:{code_6}".encode('utf-8')).hexdigest()
                now = utc_now()
                exp_iso = (now + timedelta(minutes=15)).isoformat()
                conn.execute(
                    '''INSERT INTO email_verifications (email, code_hash, expires_at, attempts, created_at)
                       VALUES (?, ?, ?, 0, ?)
                       ON CONFLICT(email) DO UPDATE SET code_hash = excluded.code_hash, expires_at = excluded.expires_at, attempts = 0, created_at = excluded.created_at''',
                    (email, code_h, exp_iso, now.isoformat())
                )
                conn.commit()
                smtp_ready = bool(cfg.get('SMTP_HOST') and cfg.get('SMTP_USER') and cfg.get('SMTP_PASS'))
                sent_ok = False
                if smtp_ready:
                    try:
                        mail_body = (
                            f"¡Hola! Bienvenido/a a VentaFlow POS.\n\n"
                            f"Tu código de verificación para activar {store_name} es:\n\n"
                            f"    {code_6}\n\n"
                            f"Ingresá este código de 6 dígitos en la pantalla de registro (vence en 15 minutos).\n"
                            f"Si no solicitaste esta cuenta, podés ignorar este mensaje."
                        )
                        sent_ok = send_smtp_email(cfg, email, f"Tu código de verificación VentaFlow POS: {code_6}", mail_body)
                    except Exception:
                        sent_ok = False
                if smtp_ready and not sent_ok:
                    self.send_json(502, {'error': 'No pudimos enviar el correo en este momento. Verificá tu dirección de email e intentá nuevamente.'})
                    return
                resp_payload = {
                    'ok': True,
                    'sent_via_email': sent_ok,
                    'smtp_configured': smtp_ready,
                    'message': f"Te enviamos un código de 6 dígitos a {email}. Revisá tu bandeja de entrada o Spam." if sent_ok else "El envío automático de correo (SMTP/Gmail) aún no fue configurado por el administrador. Podés continuar el registro."
                }
                if not smtp_ready and not IS_POSTGRES and not os.environ.get('RENDER'):
                    resp_payload['dev_code'] = code_6
                self.send_json(200, resp_payload)
            finally:
                conn.close()
            return

        # Inicio de sesión / Registro automático con Google Sign-In (GIS ID Token) (v19)
        if path == '/api/auth/google':
            if not SHIELD.check_rate('auth_google', ip, limit=12, window_sec=60):
                self.send_json(429, {'error': 'Demasiados intentos. Esperá un minuto.'})
                return
            id_token = str(body.get('id_token') or '').strip()
            custom_store = (body.get('store_name') or '').strip()[:80]
            if not id_token:
                self.send_json(400, {'error': 'Falta el token de autenticación de Google.'})
                return
            conn = get_db()
            try:
                cfg = load_config(conn)
                g_client_id = (cfg.get('GOOGLE_CLIENT_ID') or '').strip()
                if not g_client_id:
                    self.send_json(400, {'error': 'El inicio con Google aún no tiene GOOGLE_CLIENT_ID configurado en el servidor.'})
                    return
                try:
                    verify_url = f"https://oauth2.googleapis.com/tokeninfo?id_token={urllib.parse.quote(id_token, safe='')}"
                    req_g = urllib.request.Request(verify_url, headers={'User-Agent': 'VentaFlowPOS/19.0'})
                    with urllib.request.urlopen(req_g, timeout=10) as resp_g:
                        gdata = json.loads(resp_g.read().decode('utf-8'))
                except Exception:
                    self.send_json(401, {'error': 'No se pudo validar tu sesión con Google. Intentá nuevamente.'})
                    return
                aud = str(gdata.get('aud') or '').strip()
                g_email = str(gdata.get('email') or '').strip().lower()[:120]
                g_sub = str(gdata.get('sub') or '').strip()[:80]
                g_verified = str(gdata.get('email_verified') or '').lower() == 'true'
                g_name = str(gdata.get('name') or gdata.get('given_name') or '').strip()[:60]
                if aud != g_client_id or not g_email or not g_verified:
                    self.send_json(401, {'error': 'Token de Google inválido o correo no verificado por Google.'})
                    return

                now = utc_now()
                now_iso = now.isoformat()
                user = conn.execute('SELECT * FROM users WHERE email = ?', (g_email,)).fetchone()
                is_new = False
                if not user:
                    is_new = True
                    trial_days = max(0, int(cfg.get('TRIAL_DAYS') or DEFAULT_TRIAL_DAYS))
                    sub_status = 'active' if trial_days > 0 else 'pending'
                    sub_exp = (now + timedelta(days=trial_days)).isoformat() if trial_days > 0 else None
                    is_trial = 1 if trial_days > 0 else 0
                    sname = custom_store or (f"Tienda de {g_name}" if g_name else g_email.split('@')[0].title())
                    cur = conn.execute(
                        '''INSERT INTO users (email, password_hash, recovery_pin_hash, role, store_name, subscription_status, subscription_expires_at, is_trial, email_verified, google_sub, created_at)
                           VALUES (?, ?, '', 'merchant', ?, ?, ?, ?, 1, ?, ?)''',
                        (g_email, hash_password(secrets.token_urlsafe(24)), sname[:80], sub_status, sub_exp, is_trial, g_sub, now_iso)
                    )
                    uid = cur.lastrowid
                    slug = ensure_unique_slug(conn, sname[:80], uid)
                    conn.execute('INSERT INTO store_profiles (user_id, name, slug) VALUES (?, ?, ?)', (uid, sname[:80], slug))
                    conn.commit()
                    user = conn.execute('SELECT * FROM users WHERE id = ?', (uid,)).fetchone()
                else:
                    conn.execute('UPDATE users SET email_verified = 1, google_sub = COALESCE(NULLIF(google_sub, \'\'), ?) WHERE id = ?', (g_sub, user['id']))
                    conn.commit()

                sess_token = secrets.token_urlsafe(32)
                exp_iso = (now + timedelta(days=30)).isoformat()
                conn.execute(
                    'INSERT INTO sessions (token, user_id, scope, created_at, expires_at) VALUES (?, ?, ?, ?, ?)',
                    (sess_token, user['id'], 'owner', now_iso, exp_iso)
                )
                conn.commit()
                active_sub, days_left = compute_subscription_state(user)
                self.send_json(200, {
                    'token': sess_token,
                    'is_new': is_new,
                    'user': {
                        'id': user['id'],
                        'email': user['email'],
                        'role': user['role'],
                        'scope': 'owner',
                        'store_name': user['store_name'],
                        'subscription_status': 'active' if active_sub else 'expired',
                        'is_trial': bool(user['is_trial']),
                        'days_left': days_left,
                        'subscription_expires_at': user['subscription_expires_at'],
                        'has_recovery_pin': bool(user['recovery_pin_hash']),
                        'email_verified': True
                    }
                })
            finally:
                conn.close()
            return

        if path == '/api/auth/register':
            if not SHIELD.check_rate('auth_reg', ip, limit=8, window_sec=60):
                self.send_json(429, {'error': 'Demasiados registros seguidos. Espera un minuto.'})
                return
            email = (body.get('email') or '').strip().lower()[:120]
            password = str(body.get('password') or '')
            store_name = (body.get('store_name') or '').strip()[:80]
            recovery_pin = str(body.get('recovery_pin') or '').strip()[:32]

            if not email or '@' not in email or len(password) < 6 or not store_name:
                self.send_json(400, {'error': 'Completa correo válido, nombre de tienda y contraseña (mín. 6 caracteres).'})
                return
            if len(recovery_pin) < 4:
                self.send_json(400, {'error': 'Elige un PIN Secreto de Recuperación de al menos 4 dígitos para poder recuperar tu clave sin depender de soporte.'})
                return

            conn = get_db()
            try:
                exists = conn.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone()
                if exists:
                    self.send_json(409, {'error': 'Ese correo ya está registrado. Inicia sesión o recupera tu contraseña.'})
                    return

                cfg = load_config(conn)
                smtp_ready = bool(cfg.get('SMTP_HOST') and cfg.get('SMTP_USER') and cfg.get('SMTP_PASS'))
                vcode_in = re.sub(r'\D', '', str(body.get('verification_code') or ''))[:6]
                email_verified_flag = 0
                if smtp_ready or vcode_in:
                    if len(vcode_in) != 6:
                        self.send_json(400, {'error': 'Ingresá el código de 6 dígitos que enviamos a tu correo para verificar tu cuenta.'})
                        return
                    vrow = conn.execute('SELECT * FROM email_verifications WHERE email = ?', (email,)).fetchone()
                    if not vrow:
                        self.send_json(400, {'error': 'Primero solicitá el código de verificación a tu correo.'})
                        return
                    if int(vrow['attempts'] or 0) >= 5:
                        self.send_json(429, {'error': 'Demasiados intentos incorrectos. Solicitá un código nuevo.'})
                        return
                    try:
                        vexp = datetime.fromisoformat(vrow['expires_at'])
                        if vexp.tzinfo is None:
                            vexp = vexp.replace(tzinfo=timezone.utc)
                    except Exception:
                        vexp = utc_now() - timedelta(minutes=1)
                    if utc_now() > vexp:
                        self.send_json(400, {'error': 'El código venció. Solicitá uno nuevo.'})
                        return
                    expected_h = hashlib.sha256(f"{email}:{vcode_in}".encode('utf-8')).hexdigest()
                    if not hmac.compare_digest(expected_h, vrow['code_hash']):
                        conn.execute('UPDATE email_verifications SET attempts = attempts + 1 WHERE email = ?', (email,))
                        conn.commit()
                        self.send_json(400, {'error': 'Código de verificación incorrecto. Revisá tu Gmail e intentá de nuevo.'})
                        return
                    conn.execute('DELETE FROM email_verifications WHERE email = ?', (email,))
                    email_verified_flag = 1

                trial_days = max(0, int(cfg.get('TRIAL_DAYS') or DEFAULT_TRIAL_DAYS))
                now = utc_now()
                now_iso = now.isoformat()
                sub_status = 'active' if trial_days > 0 else 'pending'
                sub_exp = (now + timedelta(days=trial_days)).isoformat() if trial_days > 0 else None
                is_trial = 1 if trial_days > 0 else 0

                cur = conn.execute(
                    '''INSERT INTO users (email, password_hash, recovery_pin_hash, role, store_name, subscription_status, subscription_expires_at, is_trial, email_verified, created_at)
                       VALUES (?, ?, ?, 'merchant', ?, ?, ?, ?, ?, ?)''',
                    (email, hash_password(password), hash_password(recovery_pin), store_name, sub_status, sub_exp, is_trial, email_verified_flag, now_iso)
                )
                uid = cur.lastrowid
                slug = ensure_unique_slug(conn, store_name, uid)
                conn.execute('INSERT INTO store_profiles (user_id, name, slug) VALUES (?, ?, ?)', (uid, store_name, slug))

                sess_token = secrets.token_urlsafe(32)
                exp_iso = (now + timedelta(days=30)).isoformat()
                conn.execute(
                    'INSERT INTO sessions (token, user_id, scope, created_at, expires_at) VALUES (?, ?, ?, ?, ?)',
                    (sess_token, uid, 'owner', now_iso, exp_iso)
                )
                conn.commit()
                self.send_json(201, {
                    'token': sess_token,
                    'user': {
                        'id': uid,
                        'email': email,
                        'role': 'merchant',
                        'scope': 'owner',
                        'store_name': store_name,
                        'subscription_status': sub_status,
                        'is_trial': bool(is_trial),
                        'days_left': trial_days,
                        'subscription_expires_at': sub_exp,
                        'has_recovery_pin': True
                    }
                })
            finally:
                conn.close()
            return

        if path == '/api/auth/login':
            email = (body.get('email') or '').strip().lower()[:120]
            password = str(body.get('password') or '')
            wait_s = SHIELD.is_locked_out(ip, email)
            if wait_s > 0:
                self.send_json(429, {'error': f'Por seguridad anti-fuerza bruta, aguarda {wait_s}s antes de volver a intentar.'})
                return
            conn = get_db()
            try:
                user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
                if not user or not verify_password(password, user['password_hash']):
                    SHIELD.record_auth_failure(ip, email)
                    self.send_json(401, {'error': 'Correo o contraseña incorrectos.'})
                    return
                if user['role'] == 'admin':
                    cfg = load_config(conn)
                    if cfg.get('ADMIN_TOTP_ENABLED') == '1' and cfg.get('ADMIN_TOTP_SECRET'):
                        totp_code = str(body.get('totp_code') or '').strip()
                        if not totp_code:
                            self.send_json(200, {
                                'requires_2fa': True,
                                'message': 'Ingresa el código de 6 dígitos de tu aplicación autenticadora (2FA).'
                            })
                            return
                        if not verify_totp(cfg['ADMIN_TOTP_SECRET'], totp_code):
                            SHIELD.record_auth_failure(ip, email)
                            self.send_json(401, {'error': 'Código de seguridad 2FA incorrecto o vencido.'})
                            return
                SHIELD.clear_auth_failures(ip, email)
                sess_token = secrets.token_urlsafe(32)
                now_iso = utc_now().isoformat()
                exp_iso = (utc_now() + timedelta(days=30)).isoformat()
                conn.execute(
                    'INSERT INTO sessions (token, user_id, scope, created_at, expires_at) VALUES (?, ?, ?, ?, ?)',
                    (sess_token, user['id'], 'owner', now_iso, exp_iso)
                )
                conn.commit()
                status, days_left, exp_str, is_trial = compute_subscription_info(user)
                self.send_json(200, {
                    'token': sess_token,
                    'user': {
                        'id': user['id'],
                        'email': user['email'],
                        'role': user['role'],
                        'scope': 'owner',
                        'store_name': user['store_name'],
                        'subscription_status': status,
                        'is_trial': is_trial,
                        'days_left': days_left,
                        'subscription_expires_at': exp_str,
                        'has_recovery_pin': bool(user['recovery_pin_hash'])
                    }
                })
            finally:
                conn.close()
            return

        if path == '/api/auth/staff-login':
            identifier = (body.get('identifier') or '').strip().lower()[:120]
            pin = str(body.get('staff_pin') or '').strip()[:32]
            if not identifier or not pin:
                self.send_json(400, {'error': 'Ingresa el correo o link de la tienda y el PIN de Empleado.'})
                return
            wait_s = SHIELD.is_locked_out(ip, f"staff:{identifier}")
            if wait_s > 0:
                self.send_json(429, {'error': f'Demasiados intentos de PIN. Aguarda {wait_s}s.'})
                return
            conn = get_db()
            try:
                row = conn.execute(
                    '''SELECT u.*, sp.staff_pin
                       FROM users u
                       JOIN store_profiles sp ON sp.user_id = u.id
                       WHERE lower(u.email) = ? OR lower(sp.slug) = ?''',
                    (identifier, identifier)
                ).fetchone()
                if not row or not row['staff_pin'] or not secrets.compare_digest(str(row['staff_pin']), pin):
                    SHIELD.record_auth_failure(ip, f"staff:{identifier}")
                    self.send_json(401, {'error': 'Tienda o PIN de Empleado incorrecto.'})
                    return
                SHIELD.clear_auth_failures(ip, f"staff:{identifier}")
                status, days_left, exp_str, is_trial = compute_subscription_info(row)
                if status != 'active':
                    self.send_json(402, {'error': 'La suscripción de esta tienda no está activa.'})
                    return
                sess_token = secrets.token_urlsafe(32)
                now_iso = utc_now().isoformat()
                exp_iso = (utc_now() + timedelta(days=7)).isoformat()
                conn.execute(
                    'INSERT INTO sessions (token, user_id, scope, created_at, expires_at) VALUES (?, ?, ?, ?, ?)',
                    (sess_token, row['id'], 'staff', now_iso, exp_iso)
                )
                conn.commit()
                self.send_json(200, {
                    'token': sess_token,
                    'user': {
                        'id': row['id'],
                        'email': row['email'],
                        'role': 'merchant',
                        'scope': 'staff',
                        'store_name': row['store_name'],
                        'subscription_status': status,
                        'is_trial': is_trial,
                        'days_left': days_left,
                        'subscription_expires_at': exp_str,
                        'has_recovery_pin': True
                    }
                })
            finally:
                conn.close()
            return

        if path == '/api/auth/request-email-code':
            if not SHIELD.check_rate('email_otp', ip, limit=5, window_sec=300):
                self.send_json(429, {'error': 'Espera unos minutos antes de pedir otro código.'})
                return
            email = (body.get('email') or '').strip().lower()[:120]
            conn = get_db()
            try:
                user = conn.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone()
                cfg = load_config(conn)
                if not (cfg.get('SMTP_HOST') and cfg.get('SMTP_USER')):
                    self.send_json(400, {'error': 'Usa tu PIN Secreto de Recuperación para restablecer tu contraseña al instante.'})
                    return
                if user:
                    code = str(secrets.randbelow(900000) + 100000)
                    exp_iso = (utc_now() + timedelta(minutes=15)).isoformat()
                    conn.execute(
                        '''INSERT INTO password_resets (email, code_hash, expires_at) VALUES (?, ?, ?)
                           ON CONFLICT(email) DO UPDATE SET code_hash = excluded.code_hash, expires_at = excluded.expires_at''',
                        (email, hash_password(code), exp_iso)
                    )
                    conn.commit()
                    send_recovery_email(cfg, email, code)
                self.send_json(200, {'ok': True, 'message': 'Si el correo está registrado, enviamos un código de 6 dígitos.'})
            except Exception as e:
                self.send_json(500, {'error': f'No se pudo enviar el correo: {str(e)}'})
            finally:
                conn.close()
            return

        if path == '/api/auth/self-reset-password':
            email = (body.get('email') or '').strip().lower()[:120]
            recovery_pin = str(body.get('recovery_pin') or '').strip()[:32]
            email_code = str(body.get('email_code') or '').strip()[:16]
            new_password = str(body.get('new_password') or '')

            wait_s = SHIELD.is_locked_out(ip, f"reset:{email}")
            if wait_s > 0:
                self.send_json(429, {'error': f'Por seguridad anti-fuerza bruta, espera {wait_s}s antes de intentar de nuevo.'})
                return

            if not email or len(new_password) < 6:
                self.send_json(400, {'error': 'Ingresa tu correo y una nueva contraseña de al menos 6 caracteres.'})
                return

            conn = get_db()
            try:
                if not check_db_rate_limit(conn, 'self_reset_pin', f"{ip}:{email}", 6, 300):
                    self.send_json(429, {'error': 'Demasiados intentos seguidos. Por seguridad, esperá unos minutos.'})
                    return
                user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
                if not user:
                    SHIELD.record_auth_failure(ip, f"reset:{email}")
                    self.send_json(401, {'error': 'Correo o PIN Secreto incorrecto.'})
                    return

                verified = False
                if recovery_pin and user['role'] != 'admin' and user['recovery_pin_hash'] and verify_password(recovery_pin, user['recovery_pin_hash']):
                    verified = True
                elif email_code:
                    pr = conn.execute('SELECT * FROM password_resets WHERE email = ?', (email,)).fetchone()
                    if pr and verify_password(email_code, pr['code_hash']):
                        exp_dt = datetime.fromisoformat(pr['expires_at'])
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                        if exp_dt > utc_now():
                            verified = True
                            conn.execute('DELETE FROM password_resets WHERE email = ?', (email,))

                if not verified:
                    SHIELD.record_auth_failure(ip, f"reset:{email}")
                    if user['role'] == 'admin' and recovery_pin:
                        self.send_json(403, {'error': 'Por seguridad, el administrador solo puede cambiar su clave desde el panel autenticado o por correo SMTP.'})
                    else:
                        self.send_json(401, {'error': 'Correo o PIN Secreto incorrecto.'})
                    return

                SHIELD.clear_auth_failures(ip, f"reset:{email}")
                conn.execute('UPDATE users SET password_hash = ? WHERE id = ?', (hash_password(new_password), user['id']))
                conn.execute('DELETE FROM sessions WHERE user_id = ?', (user['id'],))

                sess_token = secrets.token_urlsafe(32)
                now_iso = utc_now().isoformat()
                exp_iso = (utc_now() + timedelta(days=30)).isoformat()
                conn.execute(
                    'INSERT INTO sessions (token, user_id, scope, created_at, expires_at) VALUES (?, ?, ?, ?, ?)',
                    (sess_token, user['id'], 'owner', now_iso, exp_iso)
                )
                conn.commit()
                status, days_left, exp_str, is_trial = compute_subscription_info(user)
                self.send_json(200, {
                    'ok': True,
                    'token': sess_token,
                    'user': {
                        'id': user['id'],
                        'email': user['email'],
                        'role': user['role'],
                        'scope': 'owner',
                        'store_name': user['store_name'],
                        'subscription_status': status,
                        'is_trial': is_trial,
                        'days_left': days_left,
                        'subscription_expires_at': exp_str,
                        'has_recovery_pin': bool(user['recovery_pin_hash'])
                    }
                })
            finally:
                conn.close()
            return

        if path == '/api/auth/change-password':
            conn = get_db()
            try:
                user, scope = self.get_session_context(conn)
                if not user:
                    self.send_json(401, {'error': 'No autenticado'})
                    return
                if scope == 'staff':
                    self.send_json(403, {'error': 'No permitido en Modo Empleado.'})
                    return

                curr_pw = str(body.get('current_password') or '')
                new_pw = str(body.get('new_password') or '')
                new_pin = str(body.get('recovery_pin') or '').strip()[:32]

                if not verify_password(curr_pw, user['password_hash']):
                    SHIELD.record_auth_failure(ip, user['email'])
                    self.send_json(401, {'error': 'Tu contraseña actual es incorrecta.'})
                    return
                if new_pw and len(new_pw) < 6:
                    self.send_json(400, {'error': 'La nueva contraseña debe tener al menos 6 caracteres.'})
                    return
                if new_pin and len(new_pin) < 4:
                    self.send_json(400, {'error': 'El PIN de recuperación debe tener al menos 4 dígitos.'})
                    return

                if new_pw:
                    conn.execute('UPDATE users SET password_hash = ? WHERE id = ?', (hash_password(new_pw), user['id']))
                    auth_h = self.headers.get('Authorization', '')
                    curr_tok = auth_h[7:].strip() if auth_h.startswith('Bearer ') else ''
                    conn.execute('DELETE FROM sessions WHERE user_id = ? AND token != ?', (user['id'], curr_tok))
                if new_pin:
                    conn.execute('UPDATE users SET recovery_pin_hash = ? WHERE id = ?', (hash_password(new_pin), user['id']))
                conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path == '/api/auth/logout-all':
            conn = get_db()
            try:
                user, scope = self.get_session_context(conn)
                if not user or scope == 'staff':
                    self.send_json(403, {'error': 'Acción reservada al titular de la cuenta.'})
                    return
                auth = self.headers.get('Authorization', '')
                curr_tok = auth[7:].strip() if auth.startswith('Bearer ') else ''
                conn.execute('DELETE FROM sessions WHERE user_id = ? AND token != ?', (user['id'], curr_tok))
                conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path == '/api/auth/logout':
            auth = self.headers.get('Authorization', '')
            if auth.startswith('Bearer '):
                token = auth[7:].strip()
                conn = get_db()
                try:
                    conn.execute('DELETE FROM sessions WHERE token = ?', (token,))
                    conn.commit()
                finally:
                    conn.close()
            self.send_json(200, {'ok': True})
            return

        if path == '/api/subscription/create-checkout':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user:
                    self.send_json(401, {'error': 'Debes iniciar sesión primero.'})
                    return
                cfg = load_config(conn)
                mp_token = cfg.get('PLATFORM_MP_ACCESS_TOKEN', '')
                mp_pay_link = cfg.get('PLATFORM_MP_PAY_LINK', '')
                if not mp_token:
                    if mp_pay_link:
                        self.send_json(200, {'init_point': mp_pay_link, 'mode': 'direct_link'})
                        return
                    self.send_json(400, {
                        'error': 'Configura tu Access Token (APP_USR-...) o tu Link de Pago de $10.000 en el Panel Admin para activar el botón de Mercado Pago.',
                        'demo_available': True
                    })
                    return

                base_url = self.get_base_url(conn)
                pref_payload = {
                    "items": [
                        {
                            "id": f"sub_trimestral_{user['id']}",
                            "title": "Suscripción Trimestral (3 Meses) - VentaFlow POS",
                            "description": f"Acceso completo por 90 días para {user['store_name']}",
                            "quantity": 1,
                            "currency_id": "ARS",
                            "unit_price": SUBSCRIPTION_PRICE
                        }
                    ],
                    "payer": {"email": user['email']},
                    "external_reference": f"sub_user_{user['id']}",
                    "back_urls": {
                        "success": f"{base_url}/api/subscription/callback",
                        "failure": f"{base_url}/?sub=failed",
                        "pending": f"{base_url}/api/subscription/callback"
                    },
                    "auto_return": "approved"
                }
                if base_url.startswith('https://'):
                    pref_payload["notification_url"] = f"{base_url}/api/webhooks/mp-subscription"

                try:
                    _, pref = mp_api_request('POST', '/checkout/preferences', mp_token, pref_payload)
                    self.send_json(200, {
                        'init_point': pref.get('init_point'),
                        'sandbox_init_point': pref.get('sandbox_init_point'),
                        'preference_id': pref.get('id')
                    })
                except urllib.error.HTTPError as e:
                    err = e.read().decode('utf-8', errors='ignore')
                    self.send_json(502, {'error': f'Error Mercado Pago: {err}'})
                except Exception as e:
                    self.send_json(500, {'error': str(e)})
            finally:
                conn.close()
            return

        if path == '/api/subscription/simulate-pay':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user:
                    self.send_json(401, {'error': 'No autenticado'})
                    return
                cfg = load_config(conn)
                in_cloud = bool(IS_POSTGRES or os.environ.get('RENDER'))
                if (in_cloud or cfg.get('PLATFORM_MP_ACCESS_TOKEN') or cfg.get('PLATFORM_MP_PAY_LINK')) and user['role'] != 'admin':
                    self.send_json(403, {'error': 'Simulación deshabilitada en producción. Abona por Mercado Pago para activar automáticamente.'})
                    return
                pid = f"courtesy_demo_{secrets.token_hex(5)}"
                activate_user_subscription(conn, user['id'], pid, 0.0, {'demo': True})
                updated = conn.execute('SELECT * FROM users WHERE id = ?', (user['id'],)).fetchone()
                status, days_left, exp_str, is_trial = compute_subscription_info(updated)
                self.send_json(200, {
                    'ok': True,
                    'subscription_status': status,
                    'is_trial': is_trial,
                    'days_left': days_left,
                    'subscription_expires_at': exp_str
                })
            finally:
                conn.close()
            return

        if path == '/api/webhooks/mp-subscription':
            query = parse_qs(parsed.query)
            topic = query.get('topic', [None])[0] or body.get('type') or body.get('topic')
            payment_id = (
                query.get('id', [None])[0]
                or query.get('data.id', [None])[0]
                or (body.get('data') or {}).get('id')
            )
            conn = get_db()
            try:
                cfg = load_config(conn)
                mp_token = cfg.get('PLATFORM_MP_ACCESS_TOKEN', '')
                if mp_token and payment_id and topic in ('payment', 'payment.created', 'payment.updated', None):
                    try:
                        code, pdata = mp_api_request('GET', f'/v1/payments/{payment_id}', mp_token)
                        if code == 200 and pdata.get('status') == 'approved':
                            ref = pdata.get('external_reference', '')
                            if ref.startswith('sub_user_') and float(pdata.get('transaction_amount', 0)) >= SUBSCRIPTION_PRICE:
                                uid = int(ref.replace('sub_user_', ''))
                                activate_user_subscription(conn, uid, payment_id, pdata.get('transaction_amount', SUBSCRIPTION_PRICE), pdata)
                    except Exception as e:
                        print("Webhook MP error:", e)
            finally:
                conn.close()
            self.send_json(200, {'received': True})
            return

        # Webhook automático por pedido de cada comercio
        if path.startswith('/api/webhooks/mp-order/'):
            try:
                owner_id = int(path.split('/')[-1])
            except Exception:
                self.send_json(200, {'received': True})
                return
            query = parse_qs(parsed.query)
            payment_id = (
                query.get('id', [None])[0]
                or query.get('data.id', [None])[0]
                or (body.get('data') or {}).get('id')
            )
            conn = get_db()
            try:
                prof = conn.execute('SELECT mp_access_token, currency_code, mp_webhook_secret FROM store_profiles WHERE user_id = ?', (owner_id,)).fetchone()
                mp_token = decrypt_secret(prof['mp_access_token'], conn) if prof else ''
                wh_sec = decrypt_secret(prof['mp_webhook_secret'], conn) if (prof and 'mp_webhook_secret' in prof.keys()) else ''
                exp_curr = resolve_mp_currency(prof)
                if wh_sec:
                    sig_ok = verify_mp_webhook_signature(
                        self.headers.get('x-signature', ''),
                        self.headers.get('x-request-id', ''),
                        str(payment_id or ''),
                        wh_sec
                    )
                    if not sig_ok:
                        record_audit_log(conn, owner_id, '', 'webhook', 'mp_webhook_invalid_sig', 'payment', str(payment_id or ''), {}, ip)
                        conn.commit()
                        self.send_json(401, {'error': 'Firma de webhook inválida'})
                        return
                if mp_token and payment_id:
                    if not claim_webhook_event_idempotent(conn, 'mercadopago', f"{owner_id}:{payment_id}", f"mp_payment_{payment_id}"):
                        self.send_json(200, {'received': True, 'duplicate': True})
                        return
                    code, pdata = mp_api_request('GET', f'/v1/payments/{payment_id}', mp_token)
                    if code == 200 and pdata.get('status') == 'approved':
                        ref = str(pdata.get('external_reference') or '')
                        if ref.startswith('ship_'):
                            oid = ref[5:]
                            ord_row = conn.execute('SELECT id, tracking_code, folio_number, customer_name, shipping_cost, shipping_payment_status, timeline_json FROM orders WHERE id = ? AND user_id = ?', (oid, owner_id)).fetchone()
                            if ord_row and (ord_row['shipping_payment_status'] or 'included') == 'pending' and is_valid_shipping_mp_payment(conn, ord_row, pdata, payment_id, expected_currency=exp_curr):
                                new_tl = append_timeline_event(ord_row['timeline_json'], 'shipping_paid', 'Envío acreditado automáticamente por Mercado Pago', f"Operación #{payment_id} · Despacho habilitado")
                                conn.execute(
                                    "UPDATE orders SET shipping_payment_status = 'paid', shipping_mp_payment_id = ?, timeline_json = ? WHERE id = ?",
                                    (str(payment_id), new_tl, oid)
                                )
                                record_audit_log(conn, owner_id, '', 'webhook', 'mp_shipping_paid', 'order', oid, {'payment_id': str(payment_id), 'amount': pdata.get('transaction_amount')}, ip)
                                conn.commit()
                                notify_order_realtime(ord_row['tracking_code'])
                                send_web_push_async(user_id=owner_id, title=f"🟢 ¡Envío acreditado! {ord_row['folio_number']}", body=f"{ord_row['customer_name']} abonó el envío. Pedido habilitado para despachar.", url='/index.html', tag=f"vf-ship-{oid}")
                                send_web_push_async(tracking_code=ord_row['tracking_code'], title='🟢 ¡Envío confirmado!', body='Tu envío fue acreditado y tu pedido quedó habilitado para despacho.', url=f"/seguimiento.html?code={ord_row['tracking_code']}", tag=f"vf-ship-{ord_row['tracking_code']}")
                        elif ref.startswith('order_'):
                            oid = ref[6:]
                            ord_row = conn.execute('SELECT id, tracking_code, total, payment_status, timeline_json FROM orders WHERE id = ? AND user_id = ?', (oid, owner_id)).fetchone()
                            if ord_row and ord_row['payment_status'] != 'paid' and is_valid_order_mp_payment(conn, ord_row, pdata, payment_id, expected_currency=exp_curr):
                                new_tl = append_timeline_event(ord_row['timeline_json'], 'paid', 'Pago acreditado automáticamente por Mercado Pago', f"Operación #{payment_id}")
                                conn.execute(
                                    "UPDATE orders SET payment_status = 'paid', mp_payment_id = ?, timeline_json = ? WHERE id = ?",
                                    (str(payment_id), new_tl, oid)
                                )
                                record_audit_log(conn, owner_id, '', 'webhook', 'mp_order_paid', 'order', oid, {'payment_id': str(payment_id), 'amount': pdata.get('transaction_amount')}, ip)
                                conn.commit()
                                notify_order_realtime(ord_row['tracking_code'])
                                send_web_push_async(user_id=owner_id, title='💰 ¡Pago acreditado en Mercado Pago!', body=f"Pedido {ord_row['tracking_code']} abonado automáticamente.", url='/index.html', tag='vf-paid')
                                send_web_push_async(tracking_code=ord_row['tracking_code'], title='✅ ¡Pago acreditado!', body='Tu pedido pasó automáticamente a la estación de empaquetado en vivo.', url=f"/seguimiento.html?code={ord_row['tracking_code']}", tag=f"vf-{ord_row['tracking_code']}")
                    elif code == 200 and pdata.get('status') in ('refunded', 'charged_back', 'cancelled'):
                        ref = str(pdata.get('external_reference') or '')
                        if ref.startswith('order_'):
                            oid = ref[6:]
                            ord_row = conn.execute('SELECT id, tracking_code, folio_number, customer_name, payment_status, timeline_json FROM orders WHERE id = ? AND user_id = ?', (oid, owner_id)).fetchone()
                            if ord_row and ord_row['payment_status'] == 'paid':
                                st_label = 'contracargo' if pdata.get('status') == 'charged_back' else 'reembolsado'
                                new_tl = append_timeline_event(ord_row['timeline_json'], 'refunded', f'⚠️ Pago {st_label} en Mercado Pago — Despacho bloqueado', f"Operación #{payment_id}")
                                conn.execute("UPDATE orders SET payment_status = 'refunded', timeline_json = ? WHERE id = ?", (new_tl, oid))
                                record_audit_log(conn, owner_id, '', 'webhook', 'mp_order_refunded', 'order', oid, {'payment_id': str(payment_id), 'status': pdata.get('status')}, ip)
                                conn.commit()
                                notify_order_realtime(ord_row['tracking_code'])
                                send_web_push_async(user_id=owner_id, title=f"🚨 Reembolso / Contracargo MP ({ord_row['folio_number']})", body=f"El pago de {ord_row['customer_name']} fue {st_label}. Despacho bloqueado automáticamente.", url='/index.html', tag=f"vf-refund-{oid}")
            except Exception as e:
                print("Order MP webhook error:", e)
            finally:
                conn.close()
            self.send_json(200, {'received': True})
            return

        if path == '/api/products':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                prod_name = (body.get('name') or '').strip()[:140]
                if not prod_name:
                    self.send_json(400, {'error': 'Ingresa el nombre del producto.'})
                    return
                pid = 'prod_' + secrets.token_hex(6)
                now_iso = utc_now().isoformat()
                variants = body.get('variants') if isinstance(body.get('variants'), list) else []
                gallery = [g for g in (sanitize_image_src(x) for x in (body.get('gallery') or [])) if g][:4]
                clean_img_url = sanitize_image_src(body.get('image_url') or '')
                stock_val = max(0, int(body.get('stock') or 0))
                if variants:
                    stock_val = sum(max(0, int(v.get('stock') or 0)) for v in variants)
                wt_tiers, wt_first_min, wt_first_price = sanitize_wholesale_tiers(
                    body.get('wholesale_tiers'),
                    body.get('wholesale_min_qty') or 0,
                    body.get('wholesale_price') or 0
                )
                pcats_list, prim_cat, prim_sub = sanitize_product_categories(
                    body.get('categories'),
                    body.get('category') or 'General',
                    body.get('subcategory') or ''
                )
                raw_bundle = body.get('bundle_items') if isinstance(body.get('bundle_items'), list) else []
                clean_bundle = [{'product_id': str(b.get('product_id') or '').strip()[:40], 'qty': max(1, min(99, int(b.get('qty') or 1)))} for b in raw_bundle[:20] if str(b.get('product_id') or '').strip()]
                conn.execute(
                    '''INSERT INTO products (id, user_id, name, description, price, compare_price, wholesale_min_qty, wholesale_price, wholesale_tiers_json, cost_price, category, subcategory, categories_json, weight_grams, stock, min_stock, barcode, sku, image_url, gallery_json, variants_json, bundle_items_json, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        pid, user['id'],
                        prod_name,
                        (body.get('description') or '').strip()[:600],
                        max(0.0, float(body.get('price') or 0)),
                        max(0.0, float(body.get('compare_price') or 0)),
                        wt_first_min,
                        wt_first_price,
                        json.dumps(wt_tiers, ensure_ascii=False),
                        max(0.0, float(body.get('cost_price') or 0)),
                        prim_cat,
                        prim_sub,
                        json.dumps(pcats_list, ensure_ascii=False),
                        max(1, min(50000, int(body.get('weight_grams') or 20))),
                        stock_val,
                        max(0, int(body.get('min_stock') or 3)),
                        (body.get('barcode') or '').strip()[:64],
                        (body.get('sku') or body.get('barcode') or '').strip()[:64],
                        clean_img_url,
                        json.dumps(gallery, ensure_ascii=False),
                        json.dumps(variants, ensure_ascii=False),
                        json.dumps(clean_bundle, ensure_ascii=False),
                        now_iso
                    )
                )
                conn.commit()
                prod = conn.execute('SELECT * FROM products WHERE id = ?', (pid,)).fetchone()
                self.send_json(201, {'product': dict(prod)})
            finally:
                conn.close()
            return

        if path == '/api/categories/save':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                raw_cats = body.get('categories') if isinstance(body.get('categories'), list) else []
                clean_cats = []
                seen_cats = set()
                for item in raw_cats[:60]:
                    if not isinstance(item, dict):
                        continue
                    cname = str(item.get('name') or '').strip()[:60]
                    if not cname or cname.lower() in seen_cats:
                        continue
                    seen_cats.add(cname.lower())
                    raw_subs = item.get('subcategories') if isinstance(item.get('subcategories'), list) else []
                    clean_subs = []
                    seen_subs = set()
                    for s in raw_subs[:40]:
                        sname = str(s or '').strip()[:60]
                        if sname and sname.lower() not in seen_subs:
                            seen_subs.add(sname.lower())
                            clean_subs.append(sname)
                    clean_cats.append({'name': cname, 'subcategories': clean_subs})
                cats_json_str = json.dumps(clean_cats, ensure_ascii=False)
                conn.execute('UPDATE store_profiles SET categories_json = ? WHERE user_id = ?', (cats_json_str, user['id']))
                conn.commit()
                self.send_json(200, {'ok': True, 'categories': clean_cats, 'categories_json': cats_json_str})
            finally:
                conn.close()
            return

        if path == '/api/categories/rename':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                old_cat = (body.get('old_name') or '').strip()[:60]
                new_cat = (body.get('new_name') or '').strip()[:60]
                parent_cat = (body.get('parent_category') or '').strip()[:60]
                if not old_cat or not new_cat:
                    self.send_json(400, {'error': 'Ingresa el nombre actual y el nuevo nombre.'})
                    return
                if parent_cat:
                    cur_cat = conn.execute(
                        'UPDATE products SET subcategory = ? WHERE user_id = ? AND lower(trim(category)) = ? AND lower(trim(subcategory)) = ?',
                        (new_cat, user['id'], parent_cat.lower(), old_cat.lower())
                    )
                else:
                    cur_cat = conn.execute(
                        'UPDATE products SET category = ? WHERE user_id = ? AND lower(trim(category)) = ?',
                        (new_cat, user['id'], old_cat.lower())
                    )
                prof_row = conn.execute('SELECT categories_json FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                try:
                    saved_cats = json.loads((prof_row['categories_json'] if prof_row and 'categories_json' in prof_row.keys() else '[]') or '[]')
                    if not isinstance(saved_cats, list):
                        saved_cats = []
                except Exception:
                    saved_cats = []
                if parent_cat:
                    for c_item in saved_cats:
                        if str(c_item.get('name') or '').strip().lower() == parent_cat.lower():
                            c_item['subcategories'] = [
                                new_cat if str(s).strip().lower() == old_cat.lower() else s
                                for s in (c_item.get('subcategories') or [])
                            ]
                else:
                    merged_cats = []
                    seen_m = {}
                    for c_item in saved_cats:
                        nm = str(c_item.get('name') or '').strip()
                        if nm.lower() == old_cat.lower():
                            nm = new_cat
                        k = nm.lower()
                        subs = [str(s).strip() for s in (c_item.get('subcategories') or []) if str(s).strip()]
                        if k in seen_m:
                            for s in subs:
                                if s.lower() not in [x.lower() for x in seen_m[k]['subcategories']]:
                                    seen_m[k]['subcategories'].append(s)
                        else:
                            obj = {'name': nm, 'subcategories': subs}
                            seen_m[k] = obj
                            merged_cats.append(obj)
                    saved_cats = merged_cats
                new_cats_json = json.dumps(saved_cats, ensure_ascii=False)
                conn.execute('UPDATE store_profiles SET categories_json = ? WHERE user_id = ?', (new_cats_json, user['id']))
                conn.commit()
                updated_prods = conn.execute('SELECT * FROM products WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()
                self.send_json(200, {'updated_count': cur_cat.rowcount, 'products': [dict(x) for x in updated_prods], 'categories_json': new_cats_json})
            finally:
                conn.close()
            return

        if path == '/api/products/apply-wholesale-rules':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                raw_rules = body.get('rules') if isinstance(body.get('rules'), list) else []
                by_qty = {}
                for r in raw_rules[:12]:
                    if not isinstance(r, dict):
                        continue
                    try:
                        mq = max(1, int(r.get('min_qty') or 0))
                        mpct = max(0.0, min(500.0, float(r.get('markup_pct') or 0)))
                    except Exception:
                        continue
                    by_qty[mq] = round(mpct, 2)
                clean_rules = [{'min_qty': k, 'markup_pct': by_qty[k]} for k in sorted(by_qty.keys())]
                rules_json_str = json.dumps(clean_rules, ensure_ascii=False)
                conn.execute('UPDATE store_profiles SET wholesale_rules_json = ? WHERE user_id = ?', (rules_json_str, user['id']))

                round_to = max(0, int(body.get('round_to') or 0))
                assignments = body.get('assignments') if isinstance(body.get('assignments'), list) else []
                updated_count = 0
                skipped_no_cost = 0
                for item in assignments[:500]:
                    if not isinstance(item, dict):
                        continue
                    pid = str(item.get('product_id') or '').strip()[:64]
                    if not pid:
                        continue
                    prod = conn.execute('SELECT id, cost_price FROM products WHERE id = ? AND user_id = ?', (pid, user['id'])).fetchone()
                    if not prod:
                        continue
                    raw_mqtys = item.get('min_qtys') if isinstance(item.get('min_qtys'), list) else []
                    sel_qtys = sorted({int(q) for q in raw_mqtys if int(q or 0) in by_qty})
                    if not sel_qtys:
                        conn.execute(
                            "UPDATE products SET wholesale_min_qty = 0, wholesale_price = 0, wholesale_tiers_json = '[]' WHERE id = ? AND user_id = ?",
                            (pid, user['id'])
                        )
                        updated_count += 1
                        continue
                    cost_v = float(prod['cost_price'] or 0)
                    if cost_v <= 0:
                        skipped_no_cost += 1
                        continue
                    tiers_out = []
                    for mq in sel_qtys:
                        pct = by_qty[mq]
                        raw_p = cost_v * (1.0 + pct / 100.0)
                        final_p = (round(raw_p / round_to) * round_to) if round_to > 1 else round(raw_p, 2)
                        tiers_out.append({'min_qty': mq, 'price': round(float(final_p), 2)})
                    wt_clean, wt_min, wt_pr = sanitize_wholesale_tiers(tiers_out, 0, 0)
                    conn.execute(
                        'UPDATE products SET wholesale_min_qty = ?, wholesale_price = ?, wholesale_tiers_json = ? WHERE id = ? AND user_id = ?',
                        (wt_min, wt_pr, json.dumps(wt_clean, ensure_ascii=False), pid, user['id'])
                    )
                    updated_count += 1
                conn.commit()
                all_p = conn.execute('SELECT * FROM products WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()
                self.send_json(200, {
                    'ok': True,
                    'updated_count': updated_count,
                    'skipped_no_cost': skipped_no_cost,
                    'rules': clean_rules,
                    'wholesale_rules_json': rules_json_str,
                    'products': [slim_product_for_client(dict(x)) for x in all_p]
                })
            finally:
                conn.close()
            return

        if path == '/api/products/bulk-import':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                rows_in = body.get('items') if isinstance(body.get('items'), list) else []
                if not rows_in:
                    self.send_json(400, {'error': 'No se encontraron productos válidos en el archivo CSV.'})
                    return
                created = 0
                updated = 0
                now_iso = utc_now().isoformat()
                for row in rows_in[:300]:
                    if not isinstance(row, dict):
                        continue
                    pname = str(row.get('name') or '').strip()[:140]
                    if not pname:
                        continue
                    try:
                        pprice = max(0.0, float(row.get('price') or 0))
                        pcost = max(0.0, float(row.get('cost_price') or 0))
                        pstock = max(0, int(float(row.get('stock') or 0)))
                        pweight = max(1, min(50000, int(float(row.get('weight_grams') or 20))))
                        w_min = max(0, int(float(row.get('wholesale_min_qty') or 0)))
                        w_pr = max(0.0, float(row.get('wholesale_price') or 0))
                    except Exception:
                        continue
                    pcat = (str(row.get('category') or 'General').strip()[:60]) or 'General'
                    psub = str(row.get('subcategory') or '').strip()[:60]
                    pbar = str(row.get('barcode') or '').strip()[:64]
                    wt_tiers, wt_min, wt_pr = sanitize_wholesale_tiers([], w_min, w_pr)
                    ex = None
                    if pbar:
                        ex = conn.execute('SELECT id FROM products WHERE user_id = ? AND barcode = ?', (user['id'], pbar)).fetchone()
                    if not ex:
                        ex = conn.execute('SELECT id FROM products WHERE user_id = ? AND lower(trim(name)) = ?', (user['id'], pname.lower())).fetchone()
                    if ex:
                        conn.execute(
                            '''UPDATE products
                               SET price = ?, cost_price = ?, stock = ?, category = ?, subcategory = ?, weight_grams = ?,
                                   wholesale_min_qty = CASE WHEN ? > 0 THEN ? ELSE wholesale_min_qty END,
                                   wholesale_price = CASE WHEN ? > 0 THEN ? ELSE wholesale_price END,
                                   wholesale_tiers_json = CASE WHEN ? > 0 THEN ? ELSE wholesale_tiers_json END
                               WHERE id = ? AND user_id = ?''',
                            (pprice, pcost, pstock, pcat, psub, pweight, wt_min, wt_min, wt_pr, wt_pr, wt_pr, json.dumps(wt_tiers, ensure_ascii=False), ex['id'], user['id'])
                        )
                        updated += 1
                    else:
                        pid = 'prod_' + secrets.token_hex(6)
                        conn.execute(
                            '''INSERT INTO products (id, user_id, name, description, price, compare_price, wholesale_min_qty, wholesale_price, wholesale_tiers_json, cost_price, category, subcategory, weight_grams, stock, min_stock, barcode, sku, image_url, gallery_json, variants_json, created_at)
                               VALUES (?, ?, ?, '', ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, 3, ?, ?, '', '[]', '[]', ?)''',
                            (pid, user['id'], pname, pprice, wt_min, wt_pr, json.dumps(wt_tiers, ensure_ascii=False), pcost, pcat, psub, pweight, pstock, pbar, pbar, now_iso)
                        )
                        created += 1
                conn.commit()
                all_p = conn.execute('SELECT * FROM products WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()
                self.send_json(200, {'ok': True, 'created': created, 'updated': updated, 'products': [slim_product_for_client(dict(x)) for x in all_p]})
            finally:
                conn.close()
            return

        if path == '/api/products/bulk-price':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                mode = str(body.get('mode') or 'adjust').strip().lower()
                if mode not in ('adjust', 'sale', 'clear_sale'):
                    mode = 'adjust'
                pct = float(body.get('percent') or 0)
                if mode == 'adjust' and (pct == 0 or pct < -95 or pct > 500):
                    self.send_json(400, {'error': 'Ingresa un porcentaje válido entre -95% y +500%.'})
                    return
                if mode == 'sale' and (abs(pct) <= 0 or abs(pct) > 90):
                    self.send_json(400, {'error': 'Ingresa un % de oferta válido entre 1% y 90%.'})
                    return
                cat = (body.get('category') or 'ALL').strip()
                round_to = max(0, int(body.get('round_to') or 0))
                apply_cost = bool(body.get('apply_to_cost'))
                raw_pids = body.get('product_ids') if isinstance(body.get('product_ids'), list) else None

                if raw_pids is not None:
                    clean_pids = [str(x).strip()[:64] for x in raw_pids if str(x).strip()]
                    if not clean_pids:
                        self.send_json(400, {'error': 'Selecciona al menos un producto para aplicar el ajuste.'})
                        return
                    all_u_prods = conn.execute('SELECT id, price, compare_price, wholesale_price, wholesale_tiers_json, cost_price FROM products WHERE user_id = ?', (user['id'],)).fetchall()
                    pid_set = set(clean_pids)
                    prods = [p for p in all_u_prods if p['id'] in pid_set]
                elif cat and cat != 'ALL':
                    prods = conn.execute('SELECT id, price, compare_price, wholesale_price, wholesale_tiers_json, cost_price FROM products WHERE user_id = ? AND category = ?', (user['id'], cat)).fetchall()
                else:
                    prods = conn.execute('SELECT id, price, compare_price, wholesale_price, wholesale_tiers_json, cost_price FROM products WHERE user_id = ?', (user['id'],)).fetchall()

                def _round_val(raw_v):
                    rv = max(0.0, float(raw_v or 0))
                    return (round(rv / round_to) * round_to) if round_to > 1 else round(rv, 2)

                if mode == 'sale':
                    disc_pct = abs(pct)
                    for p in prods:
                        cur_p = float(p['price'] or 0)
                        cur_comp = float(p['compare_price'] or 0)
                        base_orig = cur_comp if cur_comp > cur_p else cur_p
                        if base_orig <= 0:
                            continue
                        sale_p = _round_val(base_orig * (1.0 - disc_pct / 100.0))
                        if sale_p >= base_orig:
                            sale_p = round(base_orig * (1.0 - disc_pct / 100.0), 2)
                        conn.execute(
                            'UPDATE products SET price = ?, compare_price = ? WHERE id = ? AND user_id = ?',
                            (sale_p, round(base_orig, 2), p['id'], user['id'])
                        )
                elif mode == 'clear_sale':
                    for p in prods:
                        cur_p = float(p['price'] or 0)
                        cur_comp = float(p['compare_price'] or 0)
                        restored_p = cur_comp if cur_comp > cur_p else cur_p
                        conn.execute(
                            'UPDATE products SET price = ?, compare_price = 0 WHERE id = ? AND user_id = ?',
                            (round(restored_p, 2), p['id'], user['id'])
                        )
                else:
                    factor = 1.0 + (pct / 100.0)
                    for p in prods:
                        np = _round_val(float(p['price'] or 0) * factor)
                        ncomp = _round_val(float(p['compare_price'] or 0) * factor) if float(p['compare_price'] or 0) > 0 else 0.0
                        nwh = _round_val(float(p['wholesale_price'] or 0) * factor) if float(p['wholesale_price'] or 0) > 0 else 0.0
                        nc = _round_val(float(p['cost_price'] or 0) * factor) if apply_cost else round(float(p['cost_price'] or 0), 2)
                        try:
                            old_tiers = json.loads((p['wholesale_tiers_json'] if 'wholesale_tiers_json' in p.keys() else '[]') or '[]')
                            new_tiers = [{'min_qty': int(t['min_qty']), 'price': _round_val(float(t['price'] or 0) * factor)} for t in old_tiers if isinstance(t, dict) and float(t.get('price') or 0) > 0]
                        except Exception:
                            new_tiers = []
                        conn.execute(
                            'UPDATE products SET price = ?, compare_price = ?, wholesale_price = ?, wholesale_tiers_json = ?, cost_price = ? WHERE id = ? AND user_id = ?',
                            (np, ncomp, nwh, json.dumps(new_tiers, ensure_ascii=False), nc, p['id'], user['id'])
                        )
                conn.commit()
                updated_prods = conn.execute('SELECT * FROM products WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()
                self.send_json(200, {'updated_count': len(prods), 'products': [slim_product_for_client(dict(x)) for x in updated_prods]})
            finally:
                conn.close()
            return

        if path == '/api/products/batch-samples':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                samples = [
                    ("Crema Hidratante Facial Glow", "Fórmula ligera con ácido hialurónico y vitamina E. Hidratación profunda 24 hs para todo tipo de piel.", 12500, 15500, 6800, "Cuidado Facial", 14, 3, "77910001"),
                    ("Set 5 Organizadores de Viaje", "Set impermeable premium con cierre reforzado para valija y equipaje de mano.", 15900, 18900, 8500, "Hogar & Viaje", 9, 3, "77910002"),
                    ("Termo Acero Inoxidable 750ml", "Doble capa térmica frío/calor hasta 18 hs con pico cebador antiderrame.", 18500, 0, 10200, "Bazar", 6, 3, "77910003"),
                    ("Serum Vitamina C 30ml", "Concentrado antioxidante iluminador con gotero dosificador.", 11200, 13900, 5900, "Cuidado Facial", 2, 3, "77910004"),
                    ("Auriculares Inalámbricos Mini", "Bluetooth 5.3 con estuche cargador magnético y cancelación de ruido en llamadas.", 24900, 29900, 14500, "Tecnología", 0, 2, "77910005"),
                ]
                now_iso = utc_now().isoformat()
                for name, desc, price, comp, cost, cat, st, min_st, bar in samples:
                    pid = 'prod_' + secrets.token_hex(6)
                    conn.execute(
                        '''INSERT INTO products (id, user_id, name, description, price, compare_price, cost_price, category, stock, min_stock, barcode, sku, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        (pid, user['id'], name, desc, price, comp, cost, cat, st, min_st, bar, bar, now_iso)
                    )
                conn.commit()
                products = conn.execute('SELECT * FROM products WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()
                self.send_json(201, {'products': [dict(p) for p in products]})
            finally:
                conn.close()
            return

        if path == '/api/expenses':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                desc = (body.get('description') or '').strip()[:160]
                amount = float(body.get('amount') or 0)
                if not desc or amount <= 0:
                    self.send_json(400, {'error': 'Ingresa descripción y monto válido del gasto.'})
                    return
                eid = 'exp_' + secrets.token_hex(6)
                now_iso = utc_now().isoformat()
                exp_date = (body.get('expense_date') or now_iso[:10]).strip()[:16]
                conn.execute(
                    '''INSERT INTO expenses (id, user_id, category, description, amount, expense_date, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)''',
                    (eid, user['id'], (body.get('category') or 'Operativo').strip()[:60], desc, amount, exp_date, now_iso)
                )
                conn.commit()
                exp_row = conn.execute('SELECT * FROM expenses WHERE id = ?', (eid,)).fetchone()
                self.send_json(201, {'expense': dict(exp_row)})
            finally:
                conn.close()
            return

        if path == '/api/customers':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                cust_name = (body.get('name') or '').strip()[:100]
                if not cust_name:
                    self.send_json(400, {'error': 'Ingresa el nombre del cliente.'})
                    return
                cid = 'cust_' + secrets.token_hex(6)
                now_iso = utc_now().isoformat()
                conn.execute(
                    '''INSERT INTO customers (id, user_id, name, phone, address, postal_code, city, province, handle, notes, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        cid, user['id'],
                        cust_name,
                        (body.get('phone') or '').strip()[:40],
                        (body.get('address') or '').strip()[:200],
                        (body.get('postal_code') or '').strip()[:16],
                        (body.get('city') or '').strip()[:80],
                        (body.get('province') or '').strip()[:80],
                        (body.get('handle') or '').strip()[:80],
                        (body.get('notes') or '').strip()[:240],
                        now_iso
                    )
                )
                conn.commit()
                cust = conn.execute('SELECT * FROM customers WHERE id = ?', (cid,)).fetchone()
                self.send_json(201, {'customer': dict(cust)})
            finally:
                conn.close()
            return

        if path == '/api/orders':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                items = body.get('items')
                if not isinstance(items, list) or not items or len(items) > 100:
                    self.send_json(400, {'error': 'Agrega al menos un producto válido al pedido.'})
                    return

                with get_merchant_order_lock(user['id']):
                    profile = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                    folio_num = (profile['next_folio_number'] if profile else 1001)
                    folio_str = '#' + str(folio_num).zfill(6)
                    oid = 'ord_' + secrets.token_hex(6)
                    tracking_code = 'PED-' + secrets.token_hex(5).upper()
                    now_iso = utc_now().isoformat()

                    cname = (body.get('customer_name') or 'Cliente').strip()[:100]
                    cphone = (body.get('customer_phone') or '').strip()[:40]
                    cemail = (body.get('customer_email') or '').strip().lower()[:120]
                    caddr = (body.get('customer_address') or '').strip()[:220]
                    ccp = (body.get('customer_postal_code') or '').strip()[:16]
                    ccity = (body.get('customer_city') or '').strip()[:80]
                    cprov = (body.get('customer_province') or '').strip()[:80]
                    branch_name = (body.get('branch_name') or '').strip()[:120]
                    chandle = (body.get('customer_handle') or '').strip()[:80]
                    shipping_cost = max(0.0, float(body.get('shipping_cost') or 0))
                    tax_amount = max(0.0, float(body.get('tax_amount') or 0))
                    del_raw = body.get('delivery_method') or 'delivery'
                    delivery_method = del_raw if del_raw in ('delivery', 'pickup', 'branch') else 'delivery'
                    payment_method = (body.get('payment_method') or 'mercadopago').strip()[:32]
                    pay_status = 'paid' if body.get('payment_status') == 'paid' else 'pending'

                    total_cost = 0.0
                    enriched_items = []
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        pid_hint = str(item.get('productId') or item.get('product_id') or '').strip()[:40]
                        pname = (item.get('productName') or '').strip()[:140]
                        base_name = pname.split(' [')[0].split(' (')[0].strip()
                        variant_sel = (item.get('variantName') or '').strip()[:60]
                        qty = max(1, min(9999, int(item.get('quantity') or 1)))
                        prod = None
                        if pid_hint:
                            prod = conn.execute('SELECT id, stock, cost_price, variants_json FROM products WHERE user_id = ? AND id = ?', (user['id'], pid_hint)).fetchone()
                        if not prod and base_name:
                            prod = conn.execute(
                                'SELECT id, stock, cost_price, variants_json FROM products WHERE user_id = ? AND (lower(name) = ? OR lower(name) = ?)',
                                (user['id'], pname.lower(), base_name.lower())
                            ).fetchone()
                        unit_cost = float(prod['cost_price']) if prod else max(0.0, float(item.get('unitCost') or 0))
                        cost_sub = unit_cost * qty
                        total_cost += cost_sub
                        enriched = dict(item)
                        if prod:
                            enriched['productId'] = prod['id']
                        enriched['unitCost'] = unit_cost
                        enriched['costSubtotal'] = cost_sub
                        enriched_items.append(enriched)
                        if prod:
                            new_stock = max(0, int(prod['stock']) - qty)
                            variants_raw = prod['variants_json'] or '[]'
                            try:
                                vlist = json.loads(variants_raw)
                            except Exception:
                                vlist = []
                            if vlist and variant_sel:
                                for v in vlist:
                                    if str(v.get('name', '')).lower() == variant_sel.lower():
                                        v['stock'] = max(0, int(v.get('stock') or 0) - qty)
                                new_stock = sum(max(0, int(v.get('stock') or 0)) for v in vlist)
                                conn.execute('UPDATE products SET stock = ?, variants_json = ? WHERE id = ?', (new_stock, json.dumps(vlist, ensure_ascii=False), prod['id']))
                            else:
                                conn.execute('UPDATE products SET stock = ? WHERE id = ?', (new_stock, prod['id']))

                    order_total = max(0.0, float(body.get('total') or 0))
                    net_profit = (order_total - shipping_cost - tax_amount) - total_cost

                    tl_json = append_timeline_event('[]', 'created', 'Pedido registrado en tienda', f"Comprobante {folio_str}")
                    if pay_status == 'paid':
                        tl_json = append_timeline_event(tl_json, 'paid', 'Abono confirmado', '')

                    conn.execute(
                        '''INSERT INTO orders (
                               id, user_id, tracking_code, folio_number, customer_name, customer_phone, customer_email,
                               customer_address, customer_postal_code, customer_city, customer_province, branch_name,
                               customer_handle, items_json, subtotal, discount_amount,
                               discount_label, shipping_cost, tax_amount, total, total_cost, net_profit,
                               payment_status, payment_method, mp_payment_link, delivery_method, dispatch_status, timeline_json, notes, source, created_at
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, 'pos', ?)''',
                        (
                            oid, user['id'], tracking_code, folio_str, cname, cphone, cemail,
                            caddr, ccp, ccity, cprov, branch_name, chandle,
                            json.dumps(enriched_items, ensure_ascii=False),
                            max(0.0, float(body.get('subtotal') or 0)),
                            max(0.0, float(body.get('discount_amount') or 0)),
                            (body.get('discount_label') or '')[:80],
                            shipping_cost,
                            tax_amount,
                            order_total,
                            total_cost,
                            net_profit,
                            pay_status,
                            payment_method,
                            delivery_method,
                            body.get('dispatch_status') or 'to_prepare',
                            tl_json,
                            (body.get('notes') or '').strip()[:300],
                            now_iso
                        )
                    )
                    conn.execute('UPDATE store_profiles SET next_folio_number = ? WHERE user_id = ?', (folio_num + 1, user['id']))
                    upsert_customer_record(conn, user['id'], cname, cphone, caddr, chandle, ccp, ccity, cprov, inc_order=True)
                    conn.commit()

                mp_link_auto = ''
                if pay_status != 'paid' and payment_method == 'mercadopago' and profile and order_total > 0:
                    mp_tok_pos = decrypt_secret(profile['mp_access_token'], conn)
                    if mp_tok_pos:
                        base_url = self.get_base_url(conn)
                        pref_payload = {
                            "items": [{
                                "id": tracking_code,
                                "title": f"Pedido {folio_str} - {profile['name']}",
                                "quantity": 1,
                                "currency_id": resolve_mp_currency(profile),
                                "unit_price": float(order_total)
                            }],
                            "external_reference": f"order_{oid}",
                            "back_urls": {
                                "success": f"{base_url}/seguimiento.html?code={tracking_code}",
                                "failure": f"{base_url}/seguimiento.html?code={tracking_code}",
                                "pending": f"{base_url}/seguimiento.html?code={tracking_code}"
                            },
                            "auto_return": "approved"
                        }
                        if base_url.startswith('https://'):
                            pref_payload["notification_url"] = f"{base_url}/api/webhooks/mp-order/{user['id']}"
                        try:
                            _, pref = mp_api_request('POST', '/checkout/preferences', mp_tok_pos, pref_payload)
                            mp_link_auto = pref.get('init_point') or pref.get('sandbox_init_point') or ''
                            if mp_link_auto:
                                conn.execute('UPDATE orders SET mp_payment_link = ? WHERE id = ? AND user_id = ?', (mp_link_auto, oid, user['id']))
                                conn.commit()
                        except Exception:
                            mp_link_auto = ''

                order = conn.execute('SELECT * FROM orders WHERE id = ?', (oid,)).fetchone()
                self.send_json(201, {'order': dict(order), 'next_folio_number': folio_num + 1})
            finally:
                conn.close()
            return

        # Progreso automático en vivo del empacador (al controlar el 1er ítem pasa solo a 'preparing')
        if path.startswith('/api/orders/') and path.endswith('/pack-progress'):
            order_id = path.split('/')[3]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                order = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (order_id, user['id'])).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                checked = max(0, int(body.get('checked') or 0))
                total_u = max(1, int(body.get('total') or 1))
                cur_st = order['dispatch_status']
                tl_json = order['timeline_json'] or '[]'
                if cur_st == 'to_prepare' and checked > 0:
                    cur_st = 'preparing'
                    tl_json = append_timeline_event(tl_json, 'preparing', 'Armando tu pedido en este momento', f"{checked} de {total_u} unidades controladas")
                conn.execute(
                    'UPDATE orders SET dispatch_status = ?, pack_checked_count = ?, pack_total_count = ?, timeline_json = ? WHERE id = ? AND user_id = ?',
                    (cur_st, checked, total_u, tl_json, order_id, user['id'])
                )
                conn.commit()
                updated = conn.execute('SELECT * FROM orders WHERE id = ?', (order_id,)).fetchone()
                if updated:
                    notify_order_realtime(updated['tracking_code'])
                    if cur_st == 'preparing' and checked == 1:
                        send_web_push_async(tracking_code=updated['tracking_code'], title='🧑‍🔧 ¡Estamos armando tu paquete!', body=f"Controlando unidades de tu pedido {updated['folio_number']} en vivo.", url=f"/seguimiento.html?code={updated['tracking_code']}", tag=f"vf-{updated['tracking_code']}")
                self.send_json(200, {'ok': True, 'order': dict(updated)})
            finally:
                conn.close()
            return

        # Enviar mensaje en chat interno (Dueño/Despachante -> Cliente)
        if path.startswith('/api/orders/') and path.endswith('/messages'):
            order_id = path.split('/')[3]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                order = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (order_id, user['id'])).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                msg_txt = (body.get('message') or '').strip()[:800]
                if not msg_txt:
                    self.send_json(400, {'error': 'Escribe un mensaje.'})
                    return
                prof = conn.execute('SELECT name FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                sname = (prof['name'] if prof and prof['name'] else 'Tienda')[:60]
                mid = 'msg_' + secrets.token_hex(6)
                now_ts = utc_now().isoformat()
                conn.execute(
                    'INSERT INTO order_messages (id, order_id, user_id, sender_role, sender_name, message, read_by_merchant, read_by_buyer, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?)',
                    (mid, order['id'], user['id'], 'merchant', sname, msg_txt, now_ts)
                )
                conn.commit()
                notify_order_realtime(order['tracking_code'])
                send_web_push_async(
                    tracking_code=order['tracking_code'],
                    title=f"💬 {sname} ({order['folio_number']})",
                    body=msg_txt[:140],
                    url=f"/seguimiento.html?code={order['tracking_code']}",
                    tag=f"vf-chat-{order['tracking_code']}"
                )
                self.send_json(201, {'ok': True, 'message': {'id': mid, 'order_id': order['id'], 'sender_role': 'merchant', 'sender_name': sname, 'message': msg_txt, 'created_at': now_ts}})
            finally:
                conn.close()
            return

        # Enviar mensaje en chat interno (Cliente -> Dueño/Despachante)
        if path.startswith('/api/public/track/') and path.endswith('/messages'):
            if not SHIELD.check_rate('pub_chat', ip, limit=20, window_sec=60):
                self.send_json(429, {'error': 'Demasiados mensajes seguidos. Aguarda unos segundos.'})
                return
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[4].strip().upper())[:24]
            msg_txt = (body.get('message') or '').strip()[:800]
            if not msg_txt:
                self.send_json(400, {'error': 'Escribe un mensaje.'})
                return
            conn = get_db()
            try:
                order = conn.execute('SELECT * FROM orders WHERE tracking_code = ?', (tcode,)).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                mid = 'msg_' + secrets.token_hex(6)
                now_ts = utc_now().isoformat()
                cname = (order['customer_name'] or 'Cliente')[:60]
                conn.execute(
                    'INSERT INTO order_messages (id, order_id, user_id, sender_role, sender_name, message, read_by_merchant, read_by_buyer, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?)',
                    (mid, order['id'], order['user_id'], 'buyer', cname, msg_txt, now_ts)
                )
                conn.commit()
                notify_order_realtime(order['tracking_code'])
                send_web_push_async(
                    user_id=order['user_id'],
                    title=f"💬 {cname} ({order['folio_number']})",
                    body=msg_txt[:140],
                    url='/index.html',
                    tag=f"vf-chat-{order['id']}"
                )
                self.send_json(201, {'ok': True, 'message': {'id': mid, 'order_id': order['id'], 'sender_role': 'buyer', 'sender_name': cname, 'message': msg_txt, 'created_at': now_ts}})
            finally:
                conn.close()
            return

        # Verificación real contra Mercado Pago antes de aprobar o revertir el estado de pago
        if path.startswith('/api/orders/') and path.endswith('/verify-revert-payment'):
            order_id = path.split('/')[3]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                order = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (order_id, user['id'])).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                target_st = str(body.get('target_status') or 'pending').strip().lower()
                if target_st not in ('paid', 'pending'):
                    self.send_json(400, {'error': 'Estado de pago objetivo inválido.'})
                    return
                force_manual = bool(body.get('force'))
                profile = conn.execute('SELECT mp_access_token FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                mp_token = decrypt_secret(profile['mp_access_token'], conn) if profile else ''
                is_mp_order = (order['payment_method'] == 'mercadopago') or bool(order['mp_payment_id']) or bool(order['mp_payment_link'])

                mp_found_valid = False
                mp_found_id = ''
                mp_found_amt = 0.0
                mp_checked = False
                if mp_token and is_mp_order:
                    mp_checked = True
                    try:
                        if order['mp_payment_id']:
                            st_c, pdata = mp_api_request('GET', f"/v1/payments/{order['mp_payment_id']}", mp_token)
                            if st_c == 200 and is_valid_order_mp_payment(conn, order, pdata, pdata.get('id')):
                                mp_found_valid = True
                                mp_found_id = str(pdata.get('id') or '')
                                mp_found_amt = float(pdata.get('transaction_amount') or 0)
                        if not mp_found_valid:
                            st_s, sres = mp_api_request('GET', f"/v1/payments/search?external_reference=order_{order_id}&sort=date_created&criteria=desc&limit=5", mp_token)
                            if st_s == 200:
                                for p in (sres.get('results') or []):
                                    if is_valid_order_mp_payment(conn, order, p, p.get('id')):
                                        mp_found_valid = True
                                        mp_found_id = str(p.get('id') or '')
                                        mp_found_amt = float(p.get('transaction_amount') or 0)
                                        break
                    except Exception:
                        mp_checked = False

                if target_st == 'pending' and mp_checked and mp_found_valid:
                    self.send_json(409, {
                        'error': f"Mercado Pago SÍ confirma un pago APROBADO por $ {mp_found_amt:,.2f} (ID {mp_found_id}). No se puede revertir a Pendiente mientras el cobro siga aprobado en tu cuenta de Mercado Pago.",
                        'mp_verified': True,
                        'mp_payment_id': mp_found_id,
                        'paid_amount': mp_found_amt
                    })
                    return
                if target_st == 'paid' and mp_checked and not mp_found_valid and not force_manual:
                    self.send_json(409, {
                        'error': f"Mercado Pago NO registra un pago aprobado por el monto exacto ($ {float(order['total'] or 0):,.2f}) para este pedido.",
                        'mp_verified': False,
                        'can_force': True
                    })
                    return

                if target_st == 'paid':
                    tl_new = append_timeline_event(
                        order['timeline_json'], 'paid', 'Pago confirmado',
                        f"Verificado en Mercado Pago (ID {mp_found_id})" if mp_found_valid else 'Aprobado manualmente por el titular'
                    )
                    conn.execute(
                        "UPDATE orders SET payment_status = 'paid', mp_payment_id = COALESCE(NULLIF(?, ''), mp_payment_id), timeline_json = ? WHERE id = ? AND user_id = ?",
                        (mp_found_id, tl_new, order_id, user['id'])
                    )
                else:
                    tl_new = append_timeline_event(
                        order['timeline_json'], 'payment_reverted', 'Pago revertido a Pendiente',
                        'Comprobado sin pago aprobado en Mercado Pago' if mp_checked else 'Revertido manualmente por el titular'
                    )
                    conn.execute(
                        "UPDATE orders SET payment_status = 'pending', mp_payment_id = '', timeline_json = ? WHERE id = ? AND user_id = ?",
                        (tl_new, order_id, user['id'])
                    )
                conn.commit()
                updated = conn.execute('SELECT * FROM orders WHERE id = ?', (order_id,)).fetchone()
                if updated:
                    notify_order_realtime(updated['tracking_code'])
                    if target_st == 'paid':
                        send_web_push_async(tracking_code=updated['tracking_code'], title='✅ ¡Pago confirmado!', body=f"Tu pedido {updated['folio_number']} pasó a preparación prioritaria.", url=f"/seguimiento.html?code={updated['tracking_code']}", tag=f"vf-{updated['tracking_code']}")
                self.send_json(200, {'ok': True, 'mp_checked': mp_checked, 'mp_verified': mp_found_valid, 'order': slim_order_for_client(dict(updated), conn)})
            finally:
                conn.close()
            return

        # Liberación manual bajo demanda de pedidos impagos vencidos
        if path == '/api/orders/release-unpaid':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                uid = user['id']
            finally:
                conn.close()
            released = auto_release_expired_unpaid_orders(target_user_id=uid)
            self.send_json(200, {'ok': True, 'released': released})
            return

        # Cierre automático de empaque con foto real del paquete cerrado -> pasa solo a 'packed' y avisa al cliente
        if path.startswith('/api/orders/') and path.endswith('/complete-packing'):
            order_id = path.split('/')[3]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                order = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (order_id, user['id'])).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                photo_src = sanitize_image_src(body.get('packing_photo_url') or '', max_len=3_000_000)
                open_photo_src = sanitize_image_src(body.get('packing_open_photo_url') or '', max_len=3_000_000)
                total_u = max(1, int(body.get('total') or order['pack_total_count'] or 1))
                if photo_src and open_photo_src:
                    det = 'Control de calidad completado con doble foto (contenido abierto + paquete sellado)'
                elif photo_src:
                    det = 'Control de calidad completado con foto del paquete sellado'
                elif open_photo_src:
                    det = 'Control de calidad completado con foto del contenido antes de sellar'
                else:
                    det = 'Control de unidades verificado y caja cerrada'
                tl_json = append_timeline_event(order['timeline_json'], 'packed', 'Paquete empacado y listo para despacho', det)
                conn.execute(
                    """UPDATE orders
                       SET dispatch_status = 'packed',
                           packing_photo_url = CASE WHEN ? != '' THEN ? ELSE packing_photo_url END,
                           packing_open_photo_url = CASE WHEN ? != '' THEN ? ELSE packing_open_photo_url END,
                           pack_checked_count = ?, pack_total_count = ?, timeline_json = ?
                       WHERE id = ? AND user_id = ?""",
                    (photo_src, photo_src, open_photo_src, open_photo_src, total_u, total_u, tl_json, order_id, user['id'])
                )
                conn.commit()
                updated = conn.execute('SELECT * FROM orders WHERE id = ?', (order_id,)).fetchone()
                if updated:
                    notify_order_realtime(updated['tracking_code'])
                    send_web_push_async(tracking_code=updated['tracking_code'], title='📦 ¡Tu paquete ya está empacado!', body=f"Control completado con foto real de tu pedido {updated['folio_number']}.", url=f"/seguimiento.html?code={updated['tracking_code']}", tag=f"vf-{updated['tracking_code']}")
                if order['customer_email']:
                    prof = conn.execute('SELECT name FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                    b_url = self.get_base_url(conn)
                    send_stage_notification_async(order['customer_email'], prof['name'] if prof else 'Tienda', order['folio_number'], order['tracking_code'], 'packed', f"{b_url}/seguimiento.html?code={order['tracking_code']}")
                self.send_json(200, {'ok': True, 'order': dict(updated)})
            finally:
                conn.close()
            return

        # Pistola de Despacho Rápido: escanea código del pedido (PED-... / #folio / id) + guía del correo -> pasa solo a 'dispatched'
        if path == '/api/orders/scan-dispatch':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                raw_code = str(body.get('order_code') or '').strip()
                guide = str(body.get('shipping_tracking') or '').strip().upper()[:80]
                carrier = str(body.get('shipping_carrier') or 'Correo Argentino').strip()[:60]
                if not raw_code or not guide:
                    self.send_json(400, {'error': 'Escanea o ingresa el código del pedido y la guía de seguimiento.'})
                    return
                norm_up = raw_code.upper()
                folio_cand = '#' + norm_up.lstrip('#').zfill(6) if norm_up.lstrip('#').isdigit() else norm_up
                order = conn.execute(
                    '''SELECT * FROM orders
                       WHERE user_id = ? AND dispatch_status != 'cancelled'
                         AND (id = ? OR upper(tracking_code) = ? OR upper(folio_number) = ?)
                       LIMIT 1''',
                    (user['id'], raw_code, norm_up, folio_cand)
                ).fetchone()
                if not order:
                    self.send_json(404, {'error': f'No se encontró ningún pedido activo con el código "{raw_code}".'})
                    return
                tl_json = append_timeline_event(order['timeline_json'], 'dispatched', 'Paquete despachado automáticamente por escáner', f"{carrier} — Guía: {guide}")
                conn.execute(
                    "UPDATE orders SET dispatch_status = 'dispatched', shipping_carrier = ?, shipping_tracking = ?, timeline_json = ? WHERE id = ? AND user_id = ?",
                    (carrier, guide, tl_json, order['id'], user['id'])
                )
                conn.commit()
                updated = conn.execute('SELECT * FROM orders WHERE id = ?', (order['id'],)).fetchone()
                if updated:
                    notify_order_realtime(updated['tracking_code'])
                    send_web_push_async(tracking_code=updated['tracking_code'], title='🚚 ¡Tu pedido salió en camino!', body=f"{carrier} · Guía {guide} (Pedido {updated['folio_number']}).", url=f"/seguimiento.html?code={updated['tracking_code']}", tag=f"vf-{updated['tracking_code']}")
                if order['customer_email']:
                    prof = conn.execute('SELECT name FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                    b_url = self.get_base_url(conn)
                    send_stage_notification_async(order['customer_email'], prof['name'] if prof else 'Tienda', order['folio_number'], order['tracking_code'], 'dispatched', f"{b_url}/seguimiento.html?code={order['tracking_code']}", f"{carrier} — Guía: {guide}")
                self.send_json(200, {'ok': True, 'order': dict(updated)})
            finally:
                conn.close()
            return

        # Importación directa de envíos 7/7 a MiCorreo API de Correo Argentino
        if path == '/api/push/subscribe':
            endpoint = str(body.get('endpoint') or '').strip()[:500]
            sub_obj = body.get('subscription') if isinstance(body.get('subscription'), dict) else body
            if not endpoint and isinstance(sub_obj, dict):
                endpoint = str(sub_obj.get('endpoint') or '').strip()[:500]
            if not endpoint.startswith('https://'):
                self.send_json(400, {'error': 'Suscripción push inválida.'})
                return
            tcode_sub = re.sub(r'[^A-Z0-9\-]', '', str(body.get('tracking_code') or '').strip().upper())[:24]
            conn = get_db()
            try:
                user_s = self.get_current_user(conn)
                uid_s = int(user_s['id']) if user_s else 0
                now_iso = utc_now().isoformat()
                conn.execute(
                    '''INSERT INTO push_subscriptions (id, user_id, tracking_code, endpoint, subscription_json, created_at)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, tracking_code = excluded.tracking_code, subscription_json = excluded.subscription_json''',
                    ('push_' + secrets.token_hex(6), uid_s, tcode_sub, endpoint, json.dumps(sub_obj, ensure_ascii=False)[:4000], now_iso)
                )
                conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path == '/api/orders/export-micorreo-api':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                res_imp = import_orders_to_micorreo_api(conn, user['id'], body.get('order_ids'))
                self.send_json(200 if res_imp.get('ok') else 400, res_imp)
            finally:
                conn.close()
            return

        # Sincronización bajo demanda con API oficial MiCorreo de Correo Argentino
        if path == '/api/orders/sync-carrier':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                uid = user['id']
            finally:
                conn.close()
            synced = sync_correo_argentino_orders(uid)
            conn2 = get_db()
            try:
                all_orders = [dict(r) for r in conn2.execute('SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC LIMIT 300', (uid,)).fetchall()]
            finally:
                conn2.close()
            self.send_json(200, {'ok': True, 'updated_shipments': synced, 'orders': all_orders})
            return

        # Anular pedido y devolver automáticamente todo el stock (incluyendo variantes) — Exclusivo Titular
        if path.startswith('/api/orders/') and path.endswith('/cancel-restock'):
            order_id = path.split('/')[3]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                with get_merchant_order_lock(user['id']):
                    order = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (order_id, user['id'])).fetchone()
                    if not order:
                        self.send_json(404, {'error': 'Pedido no encontrado'})
                        return
                    if order['dispatch_status'] == 'cancelled':
                        self.send_json(400, {'error': 'Este pedido ya fue anulado anteriormente.'})
                        return

                    restock_order_items(conn, user['id'], order['items_json'])
                    new_tl = append_timeline_event(order['timeline_json'], 'cancelled', 'Pedido anulado y stock devuelto al catálogo', '')
                    conn.execute(
                        "UPDATE orders SET dispatch_status = 'cancelled', payment_status = 'cancelled', total = 0, total_cost = 0, net_profit = 0, timeline_json = ? WHERE id = ? AND user_id = ?",
                        (new_tl, order_id, user['id'])
                    )
                    conn.commit()
                updated = conn.execute('SELECT * FROM orders WHERE id = ?', (order_id,)).fetchone()
                prods = conn.execute('SELECT * FROM products WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()
                self.send_json(200, {'order': dict(updated), 'products': [dict(p) for p in prods]})
            finally:
                conn.close()
            return

        # Unificar varios pedidos ("Bolsita abierta" -> un solo paquete y un solo envío) — Exclusivo Titular
        if path == '/api/orders/merge':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                order_ids = body.get('order_ids') or []
                if not isinstance(order_ids, list) or len(order_ids) < 2:
                    self.send_json(400, {'error': 'Selecciona al menos 2 pedidos para unificarlos en un solo envío.'})
                    return

                rows = []
                for oid in order_ids[:15]:
                    r = conn.execute("SELECT * FROM orders WHERE id = ? AND user_id = ? AND dispatch_status != 'cancelled'", (str(oid), user['id'])).fetchone()
                    if r:
                        rows.append(r)
                if len(rows) < 2:
                    self.send_json(400, {'error': 'No se encontraron pedidos activos válidos para unificar.'})
                    return

                primary = rows[0]
                absorbed = rows[1:]
                merged_items = []
                for r in rows:
                    try:
                        its = json.loads(r['items_json'] or '[]')
                    except Exception:
                        its = []
                    merged_items.extend(its)

                new_subtotal = sum(float(r['subtotal'] or 0) for r in rows)
                new_disc = sum(float(r['discount_amount'] or 0) for r in rows)
                merged_lbls = []
                for r in rows:
                    dl = str(r['discount_label'] or '').strip()
                    if dl and dl not in merged_lbls:
                        merged_lbls.append(dl)
                new_disc_lbl = ' + '.join(merged_lbls)[:80]
                # Cobra UN SOLO envío (el mayor entre los pedidos combinados)
                new_ship = max(float(r['shipping_cost'] or 0) for r in rows)
                new_tax = sum(float(r['tax_amount'] or 0) for r in rows)
                new_cost = sum(float(r['total_cost'] or 0) for r in rows)
                new_total = max(0.0, (new_subtotal - new_disc) + new_ship + new_tax)
                new_profit = (new_total - new_ship - new_tax) - new_cost
                all_paid = all(r['payment_status'] == 'paid' for r in rows)
                absorbed_folios = ', '.join(r['folio_number'] for r in absorbed)
                new_tl = append_timeline_event(primary['timeline_json'], 'merged', 'Pedidos unificados en un único envío', f"Sumó: {absorbed_folios}")

                conn.execute(
                    '''UPDATE orders
                       SET items_json = ?, subtotal = ?, discount_amount = ?, discount_label = ?, shipping_cost = ?,
                           tax_amount = ?, total = ?, total_cost = ?, net_profit = ?,
                           payment_status = ?, mp_payment_link = '', timeline_json = ?
                       WHERE id = ? AND user_id = ?''',
                    (
                        json.dumps(merged_items, ensure_ascii=False),
                        new_subtotal, new_disc, new_disc_lbl, new_ship, new_tax, new_total, new_cost, new_profit,
                        'paid' if all_paid else 'pending', new_tl, primary['id'], user['id']
                    )
                )
                for r in absorbed:
                    conn.execute('DELETE FROM orders WHERE id = ? AND user_id = ?', (r['id'], user['id']))
                conn.commit()

                all_orders = conn.execute('SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC LIMIT 300', (user['id'],)).fetchall()
                self.send_json(200, {'merged_order_id': primary['id'], 'orders': [dict(o) for o in all_orders]})
            finally:
                conn.close()
            return

        # Autogestión del comprador en seguimiento.html: completar/corregir dirección y CP para Correo Argentino
        if path.startswith('/api/public/track/') and path.endswith('/update-address'):
            if not SHIELD.check_rate('track_addr', ip, limit=10, window_sec=60):
                self.send_json(429, {'error': 'Demasiados intentos. Aguarda un minuto.'})
                return
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[4].strip().upper())[:24]
            conn = get_db()
            try:
                order = conn.execute('SELECT * FROM orders WHERE tracking_code = ?', (tcode,)).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                if order['dispatch_status'] in ('dispatched', 'delivered', 'cancelled'):
                    self.send_json(400, {'error': 'El paquete ya salió a despacho y no admite cambio de domicilio.'})
                    return

                order_phone_digits = re.sub(r'\D', '', order['customer_phone'] or '')
                if len(order_phone_digits) >= 4:
                    provided_last4 = re.sub(r'\D', '', str(body.get('phone_last4') or ''))[-4:]
                    if provided_last4 != order_phone_digits[-4:]:
                        self.send_json(403, {'error': 'Por seguridad, ingresa los últimos 4 números del WhatsApp con el que hiciste el pedido.'})
                        return

                cname_upd = (body.get('customer_name') or order['customer_name'] or '').strip()[:100]
                cemail_upd = (body.get('customer_email') or (order['customer_email'] if 'customer_email' in order.keys() else '') or '').strip().lower()[:120]
                caddr = (body.get('customer_address') or '').strip()[:220]
                ccp = (body.get('customer_postal_code') or '').strip()[:16]
                ccity = (body.get('customer_city') or '').strip()[:80]
                cprov_raw = (body.get('customer_province') or '').strip()[:80]
                cprov = normalize_ar_province(cprov_raw)[0] or cprov_raw
                branch = (body.get('branch_name') or '').strip()[:120]
                cphone = (body.get('customer_phone') or order['customer_phone'] or '').strip()[:40]
                del_mode = body.get('delivery_method') or order['delivery_method'] or 'delivery'
                if del_mode not in ('delivery', 'branch', 'pickup'):
                    del_mode = 'delivery'

                if del_mode == 'delivery' and (not caddr or not ccp):
                    self.send_json(400, {'error': 'Completa calle/altura y Código Postal para el envío.'})
                    return
                if del_mode == 'branch' and not branch:
                    self.send_json(400, {'error': 'Elegí la sucursal oficial de Correo Argentino donde vas a retirar.'})
                    return

                full_display_addr = ', '.join(x for x in [caddr, ccity, cprov, f"CP {ccp}" if ccp else ''] if x) or order['customer_address']
                if del_mode == 'branch' and branch:
                    full_display_addr = f"Sucursal Correo: {branch}" + (f" (CP {ccp} - {cprov})" if ccp or cprov else '')
                elif del_mode == 'pickup':
                    full_display_addr = 'Retiro en Local / Punto de Entrega'

                # Recotización automática de envío Correo Argentino si cambia modalidad / CP / sucursal
                prof_addr = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (order['user_id'],)).fetchone()
                old_ship = float(order['shipping_cost'] or 0)
                net_merch_o = max(0.0, float(order['subtotal'] or 0) - float(order['discount_amount'] or 0))
                new_ship = old_ship
                if prof_addr and body.get('recalc_shipping', True) is not False:
                    if del_mode == 'pickup':
                        new_ship = 0.0
                    elif cprov or ccp:
                        # Respect free shipping coupon if already applied
                        if 'envío gratis' in str(order['discount_label'] or '').lower():
                            new_ship = 0.0
                        else:
                            q_s = quote_correo_argentino_shipping(prof_addr, conn, del_mode, cprov, ccp, net_merch_o, 20)
                            new_ship = float(q_s.get('cost') or 0)

                old_ship_pay_st = (order['shipping_payment_status'] or 'included') if 'shipping_payment_status' in order.keys() else 'included'
                new_ship_pay_st = old_ship_pay_st
                new_total = round(net_merch_o + new_ship + float(order['tax_amount'] or 0), 2)
                clear_main_mp = False
                clear_ship_mp = False

                if order['payment_status'] == 'paid':
                    if new_ship > old_ship + 0.5 and old_ship_pay_st != 'paid':
                        new_ship_pay_st = 'pending'
                        clear_ship_mp = True
                    elif new_ship <= 0:
                        new_ship_pay_st = 'included'
                else:
                    if abs(new_ship - old_ship) > 0.5:
                        clear_main_mp = True
                    new_ship_pay_st = 'included'

                ev_detail = full_display_addr + (f" · Envío: ${new_ship:,.0f}" if new_ship > 0 else " · Sin costo de envío")
                new_tl = append_timeline_event(order['timeline_json'], 'address_updated', 'Datos de envío / sucursal confirmados por el cliente', ev_detail)
                conn.execute(
                    '''UPDATE orders
                       SET customer_name = ?, customer_email = ?, customer_address = ?, customer_postal_code = ?, customer_city = ?,
                           customer_province = ?, branch_name = ?, customer_phone = ?,
                           delivery_method = ?, shipping_cost = ?, total = ?, shipping_payment_status = ?,
                           mp_payment_link = CASE WHEN ? = 1 THEN '' ELSE mp_payment_link END,
                           shipping_mp_payment_link = CASE WHEN ? = 1 THEN '' ELSE shipping_mp_payment_link END,
                           timeline_json = ?
                       WHERE id = ?''',
                    (cname_upd, cemail_upd, full_display_addr, ccp, ccity, cprov, branch, cphone, del_mode, new_ship, new_total, new_ship_pay_st, 1 if clear_main_mp else 0, 1 if clear_ship_mp else 0, new_tl, order['id'])
                )
                upsert_customer_record(conn, order['user_id'], cname_upd, cphone, full_display_addr, order['customer_handle'], ccp, ccity, cprov, inc_order=False)
                conn.commit()
                notify_order_realtime(tcode)
                self.send_json(200, {
                    'ok': True,
                    'customer_address': full_display_addr,
                    'shipping_cost': new_ship,
                    'total': new_total,
                    'shipping_payment_status': new_ship_pay_st
                })
            finally:
                conn.close()
            return

        # Autogestión del comprador en seguimiento.html: subir comprobante de transferencia bancaria
        if path.startswith('/api/public/track/') and path.endswith('/upload-proof'):
            if not SHIELD.check_rate('track_proof', ip, limit=6, window_sec=60):
                self.send_json(429, {'error': 'Demasiados intentos. Aguarda un minuto.'})
                return
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[4].strip().upper())[:24]
            proof_data = sanitize_image_src(body.get('proof_data_url') or '', max_len=950_000)
            ref_txt = (body.get('transfer_reference') or '').strip()[:120]
            if not proof_data or not proof_data.startswith('data:image/'):
                self.send_json(400, {'error': 'Adjunta una imagen válida del comprobante (JPG, PNG o WEBP).'})
                return
            conn = get_db()
            try:
                order = conn.execute('SELECT * FROM orders WHERE tracking_code = ?', (tcode,)).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                if order['payment_status'] == 'paid' or order['dispatch_status'] == 'cancelled':
                    self.send_json(400, {'error': 'Este pedido ya se encuentra abonado o cerrado.'})
                    return
                new_tl = append_timeline_event(order['timeline_json'], 'proof_uploaded', 'Comprobante de transferencia adjuntado por el cliente', ref_txt or 'En revisión por la tienda')
                conn.execute(
                    "UPDATE orders SET transfer_proof_url = ?, transfer_reference = ?, payment_method = 'transfer', timeline_json = ? WHERE id = ?",
                    (proof_data, ref_txt, new_tl, order['id'])
                )
                conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        # Generación de link de pago Mercado Pago bajo demanda desde seguimiento.html para el cliente
        if path.startswith('/api/public/track/') and path.endswith('/create-payment-link'):
            if not SHIELD.check_rate('track_mp_link', ip, limit=8, window_sec=60):
                self.send_json(429, {'error': 'Demasiadas solicitudes. Aguarda unos segundos.'})
                return
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[4].strip().upper())[:24]
            conn = get_db()
            try:
                order = conn.execute('SELECT * FROM orders WHERE tracking_code = ?', (tcode,)).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                if order['payment_status'] == 'paid' or order['dispatch_status'] == 'cancelled':
                    self.send_json(400, {'error': 'Este pedido ya figura como abonado o cerrado.'})
                    return
                if order['mp_payment_link']:
                    self.send_json(200, {'payment_link': order['mp_payment_link']})
                    return
                profile = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (order['user_id'],)).fetchone()
                mp_token = decrypt_secret(profile['mp_access_token'], conn) if profile else ''
                ext_link_cfg = (profile['external_pay_link'] or '').strip() if profile else ''
                if not mp_token and not ext_link_cfg:
                    self.send_json(400, {'error': 'La tienda aún no tiene Mercado Pago vinculado para cobro automático.'})
                    return
                # Si el pedido tenía descuento exclusivo por Transferencia/Efectivo y el comprador decide abonar con Mercado Pago,
                # se revierte únicamente el descuento por transferencia (conservando promos 2x1/3x2/% y cupones).
                m_tr = re.search(r'Desc\.\s*Transferencia\s*\(-([0-9.]+)%\)', str(order['discount_label'] or ''), re.IGNORECASE)
                if order['payment_method'] in ('transfer', 'cash') and m_tr:
                    tr_pct_old = float(m_tr.group(1) or 0)
                    if 0 < tr_pct_old < 100:
                        sub_o = float(order['subtotal'] or 0)
                        curr_net = max(0.0, sub_o - float(order['discount_amount'] or 0))
                        restored_net = min(sub_o, round(curr_net / (1.0 - (tr_pct_old / 100.0)), 2))
                        new_disc_o = max(0.0, round(sub_o - restored_net, 2))
                        parts_lbl = [p.strip() for p in str(order['discount_label'] or '').split('+') if 'transferencia' not in p.lower() and p.strip()]
                        new_lbl_o = ' + '.join(parts_lbl)[:80]
                        free_min_o = float(profile['free_shipping_min'] or 0) if profile else 0.0
                        if order['delivery_method'] == 'pickup' or (free_min_o > 0 and restored_net >= free_min_o):
                            new_ship_o = 0.0
                        elif profile:
                            new_ship_o = compute_zone_shipping_rate(profile, order['delivery_method'], order['customer_province'] or '', order['customer_postal_code'] or '')
                        else:
                            new_ship_o = float(order['shipping_cost'] or 0)
                        tax_r_o = max(0.0, float(profile['tax_rate'] or 0)) if profile else 0.0
                        new_tax_o = round(restored_net * (tax_r_o / 100.0), 2) if tax_r_o > 0 else 0.0
                        new_tot_o = round(restored_net + new_ship_o + new_tax_o, 2)
                        new_prof_o = restored_net - float(order['total_cost'] or 0)
                        conn.execute(
                            "UPDATE orders SET payment_method = 'mercadopago', discount_amount = ?, discount_label = ?, shipping_cost = ?, tax_amount = ?, total = ?, net_profit = ? WHERE id = ?",
                            (new_disc_o, new_lbl_o, new_ship_o, new_tax_o, new_tot_o, new_prof_o, order['id'])
                        )
                        conn.commit()
                        order = conn.execute('SELECT * FROM orders WHERE id = ?', (order['id'],)).fetchone()
                if not mp_token:
                    self.send_json(200, {'payment_link': ext_link_cfg})
                    return
                base_url = self.get_base_url(conn)
                pref_payload = {
                    "items": [{
                        "id": order['tracking_code'],
                        "title": f"Pedido {order['folio_number']} - {profile['name']}",
                        "quantity": 1,
                        "currency_id": resolve_mp_currency(profile),
                        "unit_price": float(order['total'])
                    }],
                    "external_reference": f"order_{order['id']}",
                    "back_urls": {
                        "success": f"{base_url}/seguimiento.html?code={order['tracking_code']}",
                        "failure": f"{base_url}/seguimiento.html?code={order['tracking_code']}",
                        "pending": f"{base_url}/seguimiento.html?code={order['tracking_code']}"
                    },
                    "auto_return": "approved"
                }
                if base_url.startswith('https://'):
                    pref_payload["notification_url"] = f"{base_url}/api/webhooks/mp-order/{order['user_id']}"
                try:
                    _, pref = mp_api_request('POST', '/checkout/preferences', mp_token, pref_payload)
                    link = pref.get('init_point') or pref.get('sandbox_init_point') or ''
                    if not link:
                        self.send_json(502, {'error': 'Mercado Pago no devolvió un enlace válido. Verifica el Access Token de la tienda.'})
                        return
                    conn.execute('UPDATE orders SET mp_payment_link = ? WHERE id = ?', (link, order['id']))
                    conn.commit()
                    self.send_json(200, {'payment_link': link})
                except Exception:
                    self.send_json(502, {'error': 'No se pudo conectar con Mercado Pago en este momento. Verifica el Access Token configurado en la tienda.'})
            finally:
                conn.close()
            return

        # Generación de link de pago independiente para el ENVÍO (previo a habilitar despacho)
        if path.startswith('/api/public/track/') and path.endswith('/create-shipping-payment-link'):
            if not SHIELD.check_rate('track_mp_link', ip, limit=8, window_sec=60):
                self.send_json(429, {'error': 'Demasiadas solicitudes. Aguarda unos segundos.'})
                return
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[4].strip().upper())[:24]
            conn = get_db()
            try:
                order = conn.execute('SELECT * FROM orders WHERE tracking_code = ?', (tcode,)).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                ship_st = (order['shipping_payment_status'] or 'included') if 'shipping_payment_status' in order.keys() else 'included'
                ship_amt = float(order['shipping_cost'] or 0)
                if ship_st != 'pending' or ship_amt <= 0:
                    self.send_json(400, {'error': 'Este pedido no tiene un envío pendiente de pago separado.'})
                    return
                existing_slink = (order['shipping_mp_payment_link'] or '') if 'shipping_mp_payment_link' in order.keys() else ''
                if existing_slink:
                    self.send_json(200, {'payment_link': existing_slink})
                    return
                profile = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (order['user_id'],)).fetchone()
                mp_token = decrypt_secret(profile['mp_access_token'], conn) if profile else ''
                ext_link_cfg = (profile['external_pay_link'] or '').strip() if profile else ''
                if not mp_token and not ext_link_cfg:
                    self.send_json(400, {'error': 'La tienda aún no tiene Mercado Pago vinculado para cobro de envío.'})
                    return
                if not mp_token:
                    self.send_json(200, {'payment_link': ext_link_cfg})
                    return
                base_url = self.get_base_url(conn)
                pref_payload = {
                    "items": [{
                        "id": f"SHIP-{order['tracking_code']}",
                        "title": f"Envío Correo Argentino - Pedido {order['folio_number']} ({profile['name']})",
                        "quantity": 1,
                        "currency_id": resolve_mp_currency(profile),
                        "unit_price": ship_amt
                    }],
                    "external_reference": f"ship_{order['id']}",
                    "back_urls": {
                        "success": f"{base_url}/seguimiento.html?code={order['tracking_code']}&ship_pay=1",
                        "failure": f"{base_url}/seguimiento.html?code={order['tracking_code']}",
                        "pending": f"{base_url}/seguimiento.html?code={order['tracking_code']}"
                    },
                    "auto_return": "approved"
                }
                if base_url.startswith('https://'):
                    pref_payload["notification_url"] = f"{base_url}/api/webhooks/mp-order/{order['user_id']}"
                try:
                    _, pref = mp_api_request('POST', '/checkout/preferences', mp_token, pref_payload)
                    link = pref.get('init_point') or pref.get('sandbox_init_point') or ''
                    if not link:
                        self.send_json(502, {'error': 'Mercado Pago no devolvió un enlace válido para el envío.'})
                        return
                    conn.execute('UPDATE orders SET shipping_mp_payment_link = ? WHERE id = ?', (link, order['id']))
                    conn.commit()
                    self.send_json(200, {'payment_link': link})
                except Exception:
                    self.send_json(502, {'error': 'No se pudo conectar con Mercado Pago para cobrar el envío.'})
            finally:
                conn.close()
            return

        # Dueño: confirmar pago de envío separado o habilitar/bloquear Dispatch Gate manualmente
        if path.startswith('/api/orders/') and path.endswith('/confirm-shipping-payment'):
            oid = path.split('/')[3]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                order = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (oid, user['id'])).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                action = str(body.get('action') or 'mark_shipping_paid').strip().lower()
                if action == 'toggle_override':
                    new_ov = 0 if int(order['dispatch_gate_override'] or 0) else 1
                    new_tl = append_timeline_event(order['timeline_json'], 'gate_override', 'Candado de despacho ajustado por el titular', 'Habilitado manualmente' if new_ov else 'Candado automático reactivado')
                    conn.execute('UPDATE orders SET dispatch_gate_override = ?, timeline_json = ? WHERE id = ?', (new_ov, new_tl, oid))
                else:
                    new_tl = append_timeline_event(order['timeline_json'], 'shipping_paid', 'Pago de envío confirmado por la tienda', 'Despacho habilitado')
                    conn.execute("UPDATE orders SET shipping_payment_status = 'paid', timeline_json = ? WHERE id = ?", (new_tl, oid))
                conn.commit()
                updated = conn.execute('SELECT * FROM orders WHERE id = ?', (oid,)).fetchone()
                notify_order_realtime(updated['tracking_code'])
                self.send_json(200, {'ok': True, 'order': slim_order_for_client(dict(updated), conn)})
            finally:
                conn.close()
            return

        # Dueño: Cambios y Devoluciones (RMA) con ajuste automático de stock (v18)
        if path.startswith('/api/orders/') and path.endswith('/rma'):
            oid = path.split('/')[3]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                order = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (oid, user['id'])).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                rma_action = str(body.get('action') or 'return').strip().lower()
                if rma_action not in ('return', 'exchange'):
                    rma_action = 'return'
                ret_pid = str(body.get('return_product_id') or '').strip()
                ret_qty = max(1, int(body.get('return_qty') or 1))
                ret_var = str(body.get('return_variant') or '').strip()
                new_pid = str(body.get('new_product_id') or '').strip()
                new_qty = max(1, int(body.get('new_qty') or 1))
                new_var = str(body.get('new_variant') or '').strip()
                reason = str(body.get('reason') or '').strip()[:160]

                if not ret_pid:
                    self.send_json(400, {'error': 'Seleccioná el producto que devuelve el cliente.'})
                    return

                detail_parts = []
                # 1. Reingresar stock del producto devuelto
                ret_prod = conn.execute('SELECT * FROM products WHERE id = ? AND user_id = ?', (ret_pid, user['id'])).fetchone()
                if ret_prod:
                    vlist = []
                    try:
                        vlist = json.loads(ret_prod['variants_json'] or '[]')
                    except Exception:
                        vlist = []
                    if ret_var and isinstance(vlist, list) and vlist:
                        for v in vlist:
                            if str(v.get('name') or '').strip().lower() == ret_var.lower():
                                v['stock'] = int(v.get('stock') or 0) + ret_qty
                                break
                        new_st = sum(max(0, int(v.get('stock') or 0)) for v in vlist)
                        conn.execute('UPDATE products SET stock = ?, variants_json = ? WHERE id = ? AND user_id = ?', (new_st, json.dumps(vlist, ensure_ascii=False), ret_pid, user['id']))
                    else:
                        conn.execute('UPDATE products SET stock = stock + ? WHERE id = ? AND user_id = ?', (ret_qty, ret_pid, user['id']))
                    detail_parts.append(f"Reingresa {ret_qty}x {ret_prod['name']}" + (f" ({ret_var})" if ret_var else ''))

                # 2. Si es cambio, descontar stock del producto nuevo
                if rma_action == 'exchange' and new_pid:
                    new_prod = conn.execute('SELECT * FROM products WHERE id = ? AND user_id = ?', (new_pid, user['id'])).fetchone()
                    if not new_prod:
                        self.send_json(404, {'error': 'Producto de reemplazo no encontrado.'})
                        return
                    nvlist = []
                    try:
                        nvlist = json.loads(new_prod['variants_json'] or '[]')
                    except Exception:
                        nvlist = []
                    if new_var and isinstance(nvlist, list) and nvlist:
                        found_nv = False
                        for v in nvlist:
                            if str(v.get('name') or '').strip().lower() == new_var.lower():
                                if int(v.get('stock') or 0) < new_qty:
                                    self.send_json(400, {'error': f"Stock insuficiente en {new_prod['name']} ({new_var})."})
                                    return
                                v['stock'] = int(v.get('stock') or 0) - new_qty
                                found_nv = True
                                break
                        if not found_nv:
                            self.send_json(400, {'error': 'Tono/variante de reemplazo no encontrado.'})
                            return
                        nst = sum(max(0, int(v.get('stock') or 0)) for v in nvlist)
                        conn.execute('UPDATE products SET stock = ?, variants_json = ? WHERE id = ? AND user_id = ?', (nst, json.dumps(nvlist, ensure_ascii=False), new_pid, user['id']))
                    else:
                        cur_n = conn.execute('UPDATE products SET stock = stock - ? WHERE id = ? AND user_id = ? AND stock >= ?', (new_qty, new_pid, user['id'], new_qty))
                        if cur_n.rowcount == 0:
                            self.send_json(400, {'error': f"Stock insuficiente en {new_prod['name']}."})
                            return
                    detail_parts.append(f"Sale {new_qty}x {new_prod['name']}" + (f" ({new_var})" if new_var else ''))

                if reason:
                    detail_parts.append(f"Motivo: {reason}")
                ev_title = 'Cambio de producto registrado (RMA)' if rma_action == 'exchange' else 'Devolución registrada (RMA)'
                new_tl = append_timeline_event(order['timeline_json'], 'rma', ev_title, ' · '.join(detail_parts))
                conn.execute('UPDATE orders SET timeline_json = ? WHERE id = ?', (new_tl, oid))
                conn.commit()
                updated_o = conn.execute('SELECT * FROM orders WHERE id = ?', (oid,)).fetchone()
                prods_all = [slim_product_for_client(dict(p)) for p in conn.execute('SELECT * FROM products WHERE user_id = ? ORDER BY created_at DESC', (user['id'],)).fetchall()]
                notify_order_realtime(updated_o['tracking_code'])
                self.send_json(200, {'ok': True, 'order': slim_order_for_client(dict(updated_o), conn), 'products': prods_all})
            finally:
                conn.close()
            return

        # Consulta en vivo bajo demanda con Correo Argentino (caché 3 min por guía)
        if path.startswith('/api/public/track/') and path.endswith('/refresh-carrier'):
            if not SHIELD.check_rate('track_ca_ref', ip, limit=6, window_sec=60):
                self.send_json(429, {'error': 'Aguarda unos segundos.'})
                return
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[4].strip().upper())[:24]
            now_t = time.time()
            last_t = _CA_MANUAL_SYNC_COOLDOWN.get(tcode, 0)
            if (now_t - last_t) < 180:
                self.send_json(200, {'ok': True, 'cached': True, 'updated': 0})
                return
            conn = get_db()
            try:
                order = conn.execute('SELECT user_id, shipping_tracking FROM orders WHERE tracking_code = ?', (tcode,)).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                uid_o = order['user_id']
                has_tr = bool(order['shipping_tracking'])
            finally:
                conn.close()
            _CA_MANUAL_SYNC_COOLDOWN[tcode] = now_t
            upd = sync_correo_argentino_orders(uid_o) if has_tr else 0
            self.send_json(200, {'ok': True, 'cached': False, 'updated': upd})
            return

        # Confirmación de recepción del paquete por el comprador
        if path.startswith('/api/public/track/') and path.endswith('/confirm-received'):
            if not SHIELD.check_rate('track_recv', ip, limit=6, window_sec=60):
                self.send_json(429, {'error': 'Aguarda unos segundos.'})
                return
            tcode = re.sub(r'[^A-Z0-9\-]', '', path.split('/')[4].strip().upper())[:24]
            conn = get_db()
            try:
                order = conn.execute('SELECT * FROM orders WHERE tracking_code = ?', (tcode,)).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                if order['dispatch_status'] in ('dispatched', 'at_branch'):
                    new_tl = append_timeline_event(order['timeline_json'], 'delivered', 'Recepción del paquete confirmada por el cliente', '¡Entregado con éxito!')
                    conn.execute("UPDATE orders SET dispatch_status = 'delivered', timeline_json = ? WHERE id = ?", (new_tl, order['id']))
                    conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path.startswith('/api/public/store/') and path.endswith('/abandoned-cart'):
            if not SHIELD.check_rate('pub_abandoned', ip, limit=20, window_sec=300):
                self.send_json(429, {'error': 'Demasiadas solicitudes.'})
                return
            slug = re.sub(r'[^a-z0-9\-]', '', path.split('/')[4].strip().lower())[:64]
            cphone = re.sub(r'\D', '', str(body.get('customer_phone') or ''))[:30]
            cname = str(body.get('customer_name') or '').strip()[:80]
            items = body.get('items') if isinstance(body.get('items'), list) else []
            tot = max(0.0, float(body.get('total') or 0))
            if len(cphone) < 7 or not items:
                self.send_json(400, {'error': 'Datos incompletos'})
                return
            conn = get_db()
            try:
                profile = conn.execute('SELECT user_id FROM store_profiles WHERE lower(slug) = ?', (slug,)).fetchone()
                if not profile:
                    self.send_json(404, {'error': 'Tienda no encontrada'})
                    return
                slim_items = [{'name': str(i.get('name') or '')[:80], 'qty': max(1, int(i.get('quantity') or i.get('qty') or 1))} for i in items[:25] if isinstance(i, dict)]
                now_iso = utc_now().isoformat()
                ex = conn.execute('SELECT id FROM abandoned_carts WHERE user_id = ? AND customer_phone = ?', (profile['user_id'], cphone)).fetchone()
                if ex:
                    conn.execute(
                        'UPDATE abandoned_carts SET customer_name = ?, items_json = ?, total = ?, updated_at = ? WHERE id = ?',
                        (cname, json.dumps(slim_items, ensure_ascii=False), tot, now_iso, ex['id'])
                    )
                else:
                    aid = 'ab_' + secrets.token_hex(6)
                    conn.execute(
                        'INSERT INTO abandoned_carts (id, user_id, customer_name, customer_phone, items_json, total, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
                        (aid, profile['user_id'], cname, cphone, json.dumps(slim_items, ensure_ascii=False), tot, now_iso)
                    )
                conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path.startswith('/api/public/store/') and path.endswith('/waitlist'):
            if not SHIELD.check_rate('pub_waitlist', ip, limit=10, window_sec=300):
                self.send_json(429, {'error': 'Demasiados intentos. Aguarda unos minutos.'})
                return
            slug = re.sub(r'[^a-z0-9\-]', '', path.split('/')[4].strip().lower())[:64]
            pid = str(body.get('product_id') or '').strip()[:80]
            cname = str(body.get('customer_name') or '').strip()[:80]
            cphone = str(body.get('customer_phone') or '').strip()[:40]
            cemail = str(body.get('customer_email') or '').strip()[:120]
            clean_digits = re.sub(r'\D', '', cphone)
            if not pid or len(clean_digits) < 6:
                self.send_json(400, {'error': 'Ingresa un número de WhatsApp válido para avisarte.'})
                return
            conn = get_db()
            try:
                profile = conn.execute('SELECT user_id, name FROM store_profiles WHERE lower(slug) = ?', (slug,)).fetchone()
                if not profile:
                    self.send_json(404, {'error': 'Tienda no encontrada'})
                    return
                prod = conn.execute('SELECT id, name FROM products WHERE id = ? AND user_id = ?', (pid, profile['user_id'])).fetchone()
                if not prod:
                    self.send_json(404, {'error': 'Producto no encontrado'})
                    return
                existing = conn.execute(
                    'SELECT id FROM stock_waitlist WHERE user_id = ? AND product_id = ? AND customer_phone = ?',
                    (profile['user_id'], pid, clean_digits)
                ).fetchone()
                if existing:
                    self.send_json(200, {'ok': True, 'already_registered': True, 'message': 'Ya estás anotado/a. Te avisaremos apenas ingrese stock.'})
                    return
                wid = 'wl_' + secrets.token_hex(6)
                conn.execute(
                    '''INSERT INTO stock_waitlist (id, user_id, product_id, product_name, customer_name, customer_phone, customer_email, notified, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)''',
                    (wid, profile['user_id'], pid, prod['name'], cname, clean_digits, cemail, utc_now().isoformat())
                )
                conn.commit()
                send_web_push_async(
                    user_id=profile['user_id'],
                    title='🔔 Lista de espera en agotado',
                    body=f"{cname or 'Un cliente'} pidió aviso cuando vuelva: {prod['name']}",
                    url='/',
                    tag=f'vf-wl-{pid}'
                )
                self.send_json(201, {'ok': True, 'id': wid, 'message': '¡Anotado! Te avisaremos por WhatsApp apenas vuelva a entrar.'})
            finally:
                conn.close()
            return

        if path.startswith('/api/public/store/') and path.endswith('/quote-shipping'):
            if not SHIELD.check_rate('pub_quote', ip, limit=40, window_sec=60):
                self.send_json(429, {'error': 'Demasiadas cotizaciones seguidas.'})
                return
            slug = re.sub(r'[^a-z0-9\-]', '', path.split('/')[4].strip().lower())[:64]
            conn = get_db()
            try:
                profile = conn.execute('SELECT * FROM store_profiles WHERE lower(slug) = ?', (slug,)).fetchone()
                if not profile:
                    self.send_json(404, {'error': 'Tienda no encontrada'})
                    return
                dmethod = (body.get('delivery_method') or 'delivery').strip().lower()
                if dmethod not in ('delivery', 'branch', 'pickup'):
                    dmethod = 'delivery'
                dprov = (body.get('customer_province') or '').strip()[:80]
                dcp = (body.get('customer_postal_code') or '').strip()[:16]
                net_m = max(0.0, float(body.get('net_merch') or 0))
                w_g = max(1, min(50000, int(body.get('total_weight_grams') or 20)))
                quote = quote_correo_argentino_shipping(profile, conn, dmethod, dprov, dcp, net_m, w_g)
                self.send_json(200, {'ok': True, **quote})
            finally:
                conn.close()
            return

        if path.startswith('/api/public/store/') and path.endswith('/validate-coupon'):
            if not SHIELD.check_rate('pub_coupon', ip, limit=15, window_sec=60):
                self.send_json(429, {'error': 'Demasiados intentos. Aguarda unos segundos.'})
                return
            slug = re.sub(r'[^a-z0-9\-]', '', path.split('/')[4].strip().lower())[:64]
            conn = get_db()
            try:
                profile = conn.execute('SELECT * FROM store_profiles WHERE lower(slug) = ?', (slug,)).fetchone()
                if not profile:
                    self.send_json(404, {'error': 'Tienda no encontrada'})
                    return
                found = find_active_coupon(profile, body.get('code') or '')
                if not found:
                    self.send_json(400, {'error': 'Cupón inválido o vencido.'})
                    return
                min_req = float(found.get('min_amount') or 0)
                if min_req > 0 and body.get('subtotal') is not None:
                    sub_in = float(body.get('subtotal') or 0)
                    if sub_in < min_req:
                        sym = (profile['currency_symbol'] or '$') if profile else '$'
                        self.send_json(400, {'error': f"Este cupón requiere una compra mínima de {sym} {min_req:,.0f}."})
                        return
                self.send_json(200, {'coupon': {k: v for k, v in found.items() if k not in ('uses_count', 'commission_paid', 'commission_pct', 'referral_sales_total')}})
            finally:
                conn.close()
            return

        if path.startswith('/api/public/store/') and path.endswith('/checkout'):
            if not SHIELD.check_rate('public_checkout', ip, limit=8, window_sec=60):
                self.send_json(429, {'error': 'Demasiados pedidos seguidos desde esta conexión. Aguarda un minuto.'})
                return
            if (body.get('website_hp') or '').strip():
                self.send_json(400, {'error': 'Solicitud bloqueada por filtro anti-bots.'})
                return

            slug = re.sub(r'[^a-z0-9\-]', '', path.split('/')[4].strip().lower())[:64]
            conn = get_db()
            try:
                profile = conn.execute('SELECT * FROM store_profiles WHERE lower(slug) = ?', (slug,)).fetchone()
                if not profile:
                    self.send_json(404, {'error': 'Tienda no encontrada'})
                    return
                owner = conn.execute('SELECT * FROM users WHERE id = ?', (profile['user_id'],)).fetchone()
                status, _, _, _ = compute_subscription_info(owner)
                if status != 'active':
                    self.send_json(403, {'error': 'Tienda temporalmente inactiva'})
                    return

                req_items = body.get('items') or []
                cname = (body.get('customer_name') or '').strip()[:100]
                cphone = (body.get('customer_phone') or '').strip()[:40]
                cemail = (body.get('customer_email') or '').strip().lower()[:120]
                raw_del = body.get('delivery_method') or 'delivery'
                if raw_del == 'pickup' and bool(profile['allow_pickup']):
                    delivery_method = 'pickup'
                elif raw_del == 'branch':
                    delivery_method = 'branch'
                else:
                    delivery_method = 'delivery'

                cstreet = (body.get('customer_address') or '').strip()[:180]
                ccp = (body.get('customer_postal_code') or '').strip()[:16]
                ccity = (body.get('customer_city') or '').strip()[:80]
                cprov = (body.get('customer_province') or '').strip()[:80]
                branch_name = (body.get('branch_name') or '').strip()[:120]

                if delivery_method == 'pickup':
                    caddr = cstreet or 'Retiro en Local / Punto de Entrega'
                elif delivery_method == 'branch':
                    caddr = f"Sucursal Correo: {branch_name or ccity}" + (f" (CP {ccp} - {cprov})" if ccp or cprov else '')
                else:
                    caddr = ', '.join(x for x in [cstreet, ccity, cprov, f"CP {ccp}" if ccp else ''] if x)

                notes = (body.get('notes') or '').strip()[:300]
                payment_method = (body.get('payment_method') or 'mercadopago').strip()[:32]
                if payment_method not in ('mercadopago', 'transfer', 'cash', 'external_link'):
                    payment_method = 'mercadopago'
                has_other_pay = bool(decrypt_secret(profile['mp_access_token'], conn) or (profile['bank_alias'] or '').strip() or (profile['external_pay_link'] or '').strip())
                if payment_method == 'cash' and not bool(profile['cash_on_delivery']) and has_other_pay:
                    self.send_json(400, {'error': 'Esta tienda no acepta pagos en efectivo. Selecciona otro medio de pago.'})
                    return

                if not cname or not cphone or not isinstance(req_items, list) or not req_items or len(req_items) > 60:
                    self.send_json(400, {'error': 'Completa tu nombre, WhatsApp y al menos un producto.'})
                    return

                with get_merchant_order_lock(owner['id']):
                    profile = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (owner['id'],)).fetchone()
                    w_cart_min_q = int(profile['wholesale_cart_min_qty'] or 0) if 'wholesale_cart_min_qty' in profile.keys() else 0
                    total_cart_units = sum(max(0, int(ri.get('quantity') or 0)) for ri in req_items if isinstance(ri, dict))
                    cart_wholesale_unlocked = (w_cart_min_q > 0 and total_cart_units >= w_cart_min_q)
                    enriched_items = []
                    subtotal = 0.0
                    total_cost = 0.0
                    total_weight_grams = 0

                    for ri in req_items:
                        if not isinstance(ri, dict):
                            continue
                        pid = str(ri.get('product_id') or '')[:40]
                        raw_q = int(ri.get('quantity') if ri.get('quantity') is not None else 1)
                        if raw_q <= 0 or raw_q > 999:
                            conn.rollback()
                            self.send_json(400, {'error': 'Cantidad inválida en el carrito.'})
                            return
                        qty = raw_q
                        vname = (ri.get('variant_name') or '').strip()[:60]
                        prod = conn.execute('SELECT * FROM products WHERE id = ? AND user_id = ?', (pid, owner['id'])).fetchone()
                        if not prod:
                            continue
                        if int(prod['stock']) < qty:
                            conn.rollback()
                            self.send_json(400, {'error': f"Stock insuficiente para {prod['name']} (disponibles: {prod['stock']})."})
                            return

                        try:
                            vlist = json.loads(prod['variants_json'] or '[]')
                            if not isinstance(vlist, list):
                                vlist = []
                        except Exception:
                            vlist = []

                        if vlist:
                            if not vname:
                                conn.rollback()
                                self.send_json(400, {'error': f"Selecciona una opción o talle para {prod['name']}."})
                                return
                            matched_v = False
                            for v in vlist:
                                if str(v.get('name', '')).strip().lower() == vname.lower():
                                    matched_v = True
                                    if int(v.get('stock') or 0) < qty:
                                        conn.rollback()
                                        self.send_json(400, {'error': f"Sin stock suficiente de {prod['name']} ({vname})."})
                                        return
                                    v['stock'] = max(0, int(v.get('stock') or 0) - qty)
                                    break
                            if not matched_v:
                                conn.rollback()
                                self.send_json(400, {'error': f"La opción '{vname}' no existe para {prod['name']}."})
                                return
                            new_st = sum(max(0, int(v.get('stock') or 0)) for v in vlist)
                            conn.execute('UPDATE products SET stock = ?, variants_json = ? WHERE id = ? AND user_id = ?', (new_st, json.dumps(vlist, ensure_ascii=False), prod['id'], owner['id']))
                        else:
                            cur_upd = conn.execute(
                                'UPDATE products SET stock = stock - ? WHERE id = ? AND user_id = ? AND stock >= ?',
                                (qty, prod['id'], owner['id'], qty)
                            )
                            if cur_upd.rowcount == 0:
                                conn.rollback()
                                self.send_json(400, {'error': f"Stock agotado para {prod['name']}."})
                                return

                        # Si es un Combo / Kit armado, descontar también el stock real de sus componentes
                        if 'bundle_items_json' in prod.keys() and (prod['bundle_items_json'] or '').strip() not in ('', '[]'):
                            try:
                                b_items = json.loads(prod['bundle_items_json'] or '[]')
                                if isinstance(b_items, list):
                                    for bi in b_items:
                                        comp_pid = str(bi.get('product_id') or '').strip()
                                        comp_qty = max(1, int(bi.get('qty') or 1)) * qty
                                        if comp_pid and comp_pid != prod['id']:
                                            conn.execute(
                                                'UPDATE products SET stock = CASE WHEN stock >= ? THEN stock - ? ELSE 0 END WHERE id = ? AND user_id = ?',
                                                (comp_qty, comp_qty, comp_pid, owner['id'])
                                            )
                            except Exception:
                                pass

                        uprice, matched_wh_min, is_surtido_wh = resolve_wholesale_unit_price(prod, qty, cart_wholesale_unlocked)
                        is_item_wh = matched_wh_min > 0
                        ucost = float(prod['cost_price'] or 0)
                        display_name = f"{prod['name']} ({vname})" if vname else prod['name']
                        if is_item_wh:
                            display_name += f" [Mayorista {matched_wh_min}+]"
                        elif is_surtido_wh:
                            display_name += f" [Mayorista Surtido]"
                        sub = uprice * qty
                        csub = ucost * qty
                        subtotal += sub
                        total_cost += csub
                        pw_g = int(prod['weight_grams'] or 20) if 'weight_grams' in prod.keys() else 20
                        total_weight_grams += max(1, pw_g) * qty
                        enriched_items.append({
                            'productId': prod['id'],
                            'productName': display_name,
                            'variantName': vname,
                            'unitPrice': uprice,
                            'unitCost': ucost,
                            'quantity': qty,
                            'subtotal': sub,
                            'costSubtotal': csub
                        })

                    if not enriched_items:
                        conn.rollback()
                        self.send_json(400, {'error': 'Productos inválidos.'})
                        return

                    # Descuentos automáticos acumulables (Promo Automática 2x1/3x2/% + Cupón + % Transferencia)
                    discount_amount = 0.0
                    disc_parts = []
                    auto_disc, auto_lbl = compute_auto_store_promo(profile, enriched_items, subtotal)
                    if auto_disc > 0:
                        discount_amount += auto_disc
                        disc_parts.append(auto_lbl)

                    after_auto = max(0.0, subtotal - discount_amount)
                    coupon_obj = find_active_coupon(profile, body.get('coupon_code') or '')
                    if coupon_obj and coupon_obj.get('one_per_customer') and cphone:
                        clean_cph = re.sub(r'\D', '', cphone)
                        if clean_cph:
                            prev_use = conn.execute(
                                "SELECT id FROM orders WHERE user_id = ? AND dispatch_status != 'cancelled' AND UPPER(discount_label) LIKE ? AND REPLACE(REPLACE(customer_phone, '-', ''), ' ', '') LIKE ?",
                                (owner['id'], f"%{coupon_obj['code']}%", f"%{clean_cph[-8:]}%")
                            ).fetchone()
                            if prev_use:
                                coupon_obj = None
                    coupon_free_ship = False
                    coupon_applied_code = ''
                    if coupon_obj and (float(coupon_obj.get('min_amount') or 0) <= 0 or after_auto >= float(coupon_obj.get('min_amount') or 0)):
                        ctype = coupon_obj.get('type') or 'pct'
                        coupon_applied_code = coupon_obj['code']
                        if ctype == 'free_shipping':
                            coupon_free_ship = True
                            disc_parts.append(f"Cupón {coupon_obj['code']} (Envío Gratis)")
                        elif ctype == 'fixed' and float(coupon_obj.get('amount') or 0) > 0:
                            c_disc = round(min(after_auto, float(coupon_obj['amount'])), 2)
                            discount_amount = round(discount_amount + c_disc, 2)
                            disc_parts.append(f"Cupón {coupon_obj['code']} (-${int(c_disc)})")
                        elif ctype in ('2x1', '3x2', 'second_unit_pct'):
                            c_disc, c_lbl = compute_promo_discount(ctype, float(coupon_obj.get('pct') or 0), coupon_obj.get('scope') or 'cart_lowest', enriched_items, after_auto, label_prefix=f"Cupón {coupon_obj['code']}")
                            if c_disc > 0:
                                c_disc = round(min(after_auto, c_disc), 2)
                                discount_amount = round(discount_amount + c_disc, 2)
                                disc_parts.append(c_lbl)
                        elif ctype == 'referral':
                            rpct = float(coupon_obj.get('pct') or 0)
                            rname = coupon_obj.get('referrer_name') or coupon_obj['code']
                            if rpct > 0:
                                c_disc = round(after_auto * (rpct / 100.0), 2)
                                discount_amount = round(discount_amount + c_disc, 2)
                                disc_parts.append(f"Referido {rname} (-{int(rpct) if rpct.is_integer() else rpct}%)")
                            else:
                                disc_parts.append(f"Referido {rname} ({coupon_obj['code']})")
                        elif float(coupon_obj.get('pct') or 0) > 0:
                            c_disc = round(after_auto * (coupon_obj['pct'] / 100.0), 2)
                            discount_amount = round(discount_amount + c_disc, 2)
                            disc_parts.append(f"Cupón {coupon_obj['code']} (-{int(coupon_obj['pct'])}%)")

                    after_coupon = max(0.0, subtotal - discount_amount)
                    tr_pct = float(profile['transfer_discount_pct'] or 0) if 'transfer_discount_pct' in profile.keys() else 0.0
                    if payment_method in ('transfer', 'cash') and tr_pct > 0:
                        t_disc = round(after_coupon * (tr_pct / 100.0), 2)
                        discount_amount = round(discount_amount + t_disc, 2)
                        disc_parts.append(f"Desc. Transferencia (-{int(tr_pct) if tr_pct.is_integer() else tr_pct}%)")

                    discount_label = ' + '.join(disc_parts)[:80]
                    net_merchandise = max(0.0, subtotal - discount_amount)

                    q_ship = quote_correo_argentino_shipping(profile, conn, delivery_method, cprov, ccp, net_merchandise, total_weight_grams or 20)
                    shipping_cost = 0.0 if coupon_free_ship else float(q_ship['cost'])

                    tax_rate = max(0.0, float(profile['tax_rate'] or 0))
                    tax_amount = round(net_merchandise * (tax_rate / 100.0), 2) if tax_rate > 0 else 0.0
                    grand_total = round(net_merchandise + shipping_cost + tax_amount, 2)

                    folio_num = int(profile['next_folio_number'] or 1001)
                    folio_str = '#' + str(folio_num).zfill(6)
                    oid = 'ord_' + secrets.token_hex(6)
                    tracking_code = 'PED-' + secrets.token_hex(5).upper()
                    now_iso = utc_now().isoformat()
                    net_profit = net_merchandise - total_cost
                    tl_json = append_timeline_event('[]', 'created', 'Pedido recibido desde Tienda Online', f"Folio {folio_str}")

                    conn.execute(
                        '''INSERT INTO orders (
                               id, user_id, tracking_code, folio_number, customer_name, customer_phone, customer_email,
                               customer_address, customer_postal_code, customer_city, customer_province, branch_name,
                               customer_handle, items_json, subtotal, discount_amount,
                               discount_label, shipping_cost, tax_amount, total, total_cost, net_profit,
                               payment_status, payment_method, mp_payment_link, delivery_method,
                               dispatch_status, timeline_json, notes, source, created_at
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, '', ?, 'to_prepare', ?, ?, 'web_store', ?)''',
                        (
                            oid, owner['id'], tracking_code, folio_str, cname, cphone, cemail,
                            caddr, ccp, ccity, cprov, branch_name,
                            json.dumps(enriched_items, ensure_ascii=False),
                            subtotal, discount_amount, discount_label, shipping_cost, tax_amount, grand_total, total_cost, net_profit,
                            payment_method, delivery_method, tl_json, notes, now_iso
                        )
                    )
                    conn.execute('UPDATE store_profiles SET next_folio_number = ? WHERE user_id = ?', (folio_num + 1, owner['id']))
                    if coupon_applied_code:
                        try:
                            cur_coupons = json.loads(profile['coupons_json'] or '[]')
                            changed_c = False
                            for cc in cur_coupons:
                                if str(cc.get('code') or '').strip().upper() == coupon_applied_code:
                                    cc['uses_count'] = int(cc.get('uses_count') or 0) + 1
                                    if str(cc.get('type') or '') == 'referral':
                                        cc['referral_sales_total'] = round(float(cc.get('referral_sales_total') or 0) + float(net_merchandise), 2)
                                    changed_c = True
                                    break
                            if changed_c:
                                conn.execute('UPDATE store_profiles SET coupons_json = ? WHERE user_id = ?', (json.dumps(cur_coupons, ensure_ascii=False), owner['id']))
                        except Exception:
                            pass
                    upsert_customer_record(conn, owner['id'], cname, cphone, caddr, 'Tienda Web', ccp, ccity, cprov, inc_order=True)
                    conn.execute(
                        'DELETE FROM abandoned_carts WHERE user_id = ? AND customer_phone = ?',
                        (owner['id'], re.sub(r'\D', '', cphone))
                    )
                    conn.commit()
                send_web_push_async(user_id=owner['id'], title=f"🛍️ Nuevo pedido {folio_str}", body=f"{cname} · {profile['currency_symbol'] or '$'} {grand_total:,.0f}", url='/index.html', tag='vf-new-order')

                mp_link = ''
                mp_warning = ''
                mp_token = decrypt_secret(profile['mp_access_token'], conn)
                if payment_method == 'mercadopago' and mp_token and grand_total > 0:
                    base_url = self.get_base_url(conn)
                    summary_parts = [f"{it['quantity']}x {it['productName']}" for it in enriched_items[:5]]
                    if discount_amount > 0:
                        summary_parts.append(f"Ahorro: -{discount_amount:,.0f} ({discount_label})")
                    summary_parts.append("Envío GRATIS" if shipping_cost <= 0 else f"Envío: {shipping_cost:,.0f}")
                    pref_payload = {
                        "items": [{
                            "id": tracking_code,
                            "title": f"Pedido {folio_str} — {profile['name']}",
                            "description": " | ".join(summary_parts)[:250],
                            "quantity": 1,
                            "currency_id": resolve_mp_currency(profile),
                            "unit_price": round(float(grand_total), 2)
                        }],
                        "payer": {
                            "name": cname[:80],
                            **({"email": cemail} if cemail and '@' in cemail else {})
                        },
                        "statement_descriptor": re.sub(r'[^A-Za-z0-9 ]', '', profile['name'] or 'TIENDA')[:13].strip() or "VENTAFLOW",
                        "external_reference": f"order_{oid}",
                        "back_urls": {
                            "success": f"{base_url}/seguimiento.html?code={tracking_code}",
                            "failure": f"{base_url}/seguimiento.html?code={tracking_code}",
                            "pending": f"{base_url}/seguimiento.html?code={tracking_code}"
                        },
                        "auto_return": "approved"
                    }
                    if base_url.startswith('https://'):
                        pref_payload["notification_url"] = f"{base_url}/api/webhooks/mp-order/{owner['id']}"
                    try:
                        _, pref = mp_api_request('POST', '/checkout/preferences', mp_token, pref_payload)
                        mp_link = pref.get('init_point') or pref.get('sandbox_init_point') or ''
                        if mp_link:
                            conn.execute('UPDATE orders SET mp_payment_link = ? WHERE id = ? AND user_id = ?', (mp_link, oid, owner['id']))
                            conn.commit()
                    except Exception:
                        mp_link = ''
                        if payment_method == 'mercadopago':
                            mp_warning = 'El pedido quedó registrado, pero el link de Mercado Pago no pudo generarse automáticamente (revisa el Access Token de la tienda o abona por otro medio en tu seguimiento).'
                if cemail and '@' in cemail:
                    base_u = self.get_base_url(conn)
                    sym = profile['currency_symbol'] or '$'
                    send_order_confirmation_async(cemail, profile['name'], folio_str, tracking_code, f"{sym} {grand_total:,.0f}", f"{base_u}/seguimiento.html?code={tracking_code}")
                self.send_json(201, {
                    'order': {
                        'folio_number': folio_str,
                        'tracking_code': tracking_code,
                        'subtotal': subtotal,
                        'discount_amount': discount_amount,
                        'discount_label': discount_label,
                        'shipping_cost': shipping_cost,
                        'tax_amount': tax_amount,
                        'total': grand_total
                    },
                    'payment_link': mp_link,
                    'mp_warning': mp_warning,
                    'external_pay_link': profile['external_pay_link'] or '',
                    'bank_alias': profile['bank_alias'] or '',
                    'bank_holder': profile['bank_holder'] or '',
                    'tracking_url': f"/seguimiento.html?code={tracking_code}",
                    'store_phone': profile['phone']
                })
            finally:
                conn.close()
            return

        if path.startswith('/api/orders/') and path.endswith('/payment-link'):
            order_id = path.split('/')[3]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                order = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (order_id, user['id'])).fetchone()
                if not order:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return
                profile = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                mp_token = decrypt_secret(profile['mp_access_token'], conn) if profile else ''
                if not mp_token:
                    if profile and profile['external_pay_link']:
                        self.send_json(200, {'payment_link': profile['external_pay_link'], 'mode': 'external'})
                        return
                    self.send_json(400, {'error': 'Configura primero tu Access Token de Mercado Pago en Cobros MP.'})
                    return

                base_url = self.get_base_url(conn)
                pref_payload = {
                    "items": [
                        {
                            "id": order['tracking_code'],
                            "title": f"Pedido {order['folio_number']} - {profile['name']}",
                            "quantity": 1,
                            "currency_id": resolve_mp_currency(profile),
                            "unit_price": float(order['total'])
                        }
                    ],
                    "external_reference": f"order_{order_id}",
                    "back_urls": {
                        "success": f"{base_url}/seguimiento.html?code={order['tracking_code']}",
                        "failure": f"{base_url}/seguimiento.html?code={order['tracking_code']}",
                        "pending": f"{base_url}/seguimiento.html?code={order['tracking_code']}"
                    },
                    "auto_return": "approved"
                }
                if base_url.startswith('https://'):
                    pref_payload["notification_url"] = f"{base_url}/api/webhooks/mp-order/{user['id']}"
                try:
                    _, pref = mp_api_request('POST', '/checkout/preferences', mp_token, pref_payload)
                    link = pref.get('init_point') or pref.get('sandbox_init_point') or ''
                    conn.execute('UPDATE orders SET mp_payment_link = ? WHERE id = ?', (link, order_id))
                    conn.commit()
                    self.send_json(200, {'payment_link': link, 'preference_id': pref.get('id')})
                except urllib.error.HTTPError as e:
                    self.send_json(502, {'error': f'Error Mercado Pago: {e.read().decode("utf-8", errors="ignore")}'})
                except Exception as e:
                    self.send_json(500, {'error': str(e)})
            finally:
                conn.close()
            return

        if path == '/api/admin/activate-user':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Solo administrador'})
                    return
                target_id = int(body.get('user_id') or 0)
                action = body.get('action') or 'activate'
                days_val = max(1, min(3650, int(body.get('days') or SUBSCRIPTION_DAYS)))
                is_courtesy = bool(body.get('courtesy'))
                if action == 'suspend':
                    conn.execute("UPDATE users SET subscription_status = 'expired' WHERE id = ? AND role != 'admin'", (target_id,))
                    conn.commit()
                else:
                    pid_tag = f"courtesy_{secrets.token_hex(4)}" if is_courtesy else f"admin_{secrets.token_hex(4)}"
                    amt_val = 0.0 if is_courtesy else float(body.get('amount') if body.get('amount') is not None else SUBSCRIPTION_PRICE)
                    activate_user_subscription(conn, target_id, pid_tag, amt_val, {'manual_admin': True, 'courtesy': is_courtesy, 'days': days_val}, days=days_val)
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path == '/api/admin/create-account':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Solo administrador'})
                    return
                email = (body.get('email') or '').strip().lower()[:120]
                password = str(body.get('password') or '').strip()
                store_name = (body.get('store_name') or '').strip()[:80]
                recovery_pin = str(body.get('recovery_pin') or '1234').strip()[:32]
                days_val = max(1, min(3650, int(body.get('days') or 365)))
                is_courtesy = bool(body.get('courtesy', True))

                if not email or '@' not in email or len(password) < 6 or not store_name:
                    self.send_json(400, {'error': 'Completa correo, contraseña (mín. 6 caracteres) y nombre de tienda.'})
                    return

                existing = conn.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone()
                now = utc_now()
                now_iso = now.isoformat()
                exp_iso = (now + timedelta(days=days_val)).isoformat()
                pid_tag = f"courtesy_{secrets.token_hex(4)}" if is_courtesy else f"admin_{secrets.token_hex(4)}"

                if existing:
                    uid = existing['id']
                    conn.execute(
                        '''UPDATE users
                           SET password_hash = ?, recovery_pin_hash = ?, store_name = ?,
                               subscription_status = 'active', is_trial = 0,
                               subscription_expires_at = ?, mp_last_payment_id = ?
                           WHERE id = ? AND role != 'admin' ''',
                        (hash_password(password), hash_password(recovery_pin), store_name, exp_iso, pid_tag, uid)
                    )
                    prof = conn.execute('SELECT slug FROM store_profiles WHERE user_id = ?', (uid,)).fetchone()
                    slug = prof['slug'] if prof and prof['slug'] else ensure_unique_slug(conn, store_name, uid)
                    if not prof:
                        conn.execute('INSERT INTO store_profiles (user_id, name, slug) VALUES (?, ?, ?)', (uid, store_name, slug))
                    else:
                        conn.execute('UPDATE store_profiles SET name = ?, slug = ? WHERE user_id = ?', (store_name, slug, uid))
                else:
                    cur = conn.execute(
                        '''INSERT INTO users (email, password_hash, recovery_pin_hash, role, store_name, subscription_status, subscription_expires_at, is_trial, mp_last_payment_id, created_at)
                           VALUES (?, ?, ?, 'merchant', ?, 'active', ?, 0, ?, ?)''',
                        (email, hash_password(password), hash_password(recovery_pin), store_name, exp_iso, pid_tag, now_iso)
                    )
                    uid = cur.lastrowid
                    slug = ensure_unique_slug(conn, store_name, uid)
                    conn.execute('INSERT INTO store_profiles (user_id, name, slug) VALUES (?, ?, ?)', (uid, store_name, slug))

                amt_val = 0.0 if is_courtesy else float(SUBSCRIPTION_PRICE)
                conn.execute(
                    '''INSERT OR IGNORE INTO subscription_payments (user_id, mp_payment_id, amount, status, raw_json, created_at)
                       VALUES (?, ?, ?, 'approved', ?, ?)''',
                    (uid, pid_tag, amt_val, json.dumps({'created_by_admin': True, 'courtesy': is_courtesy, 'days': days_val}), now_iso)
                )
                conn.commit()
                self.send_json(201, {
                    'ok': True,
                    'account': {
                        'user_id': uid,
                        'email': email,
                        'store_name': store_name,
                        'slug': slug,
                        'days': days_val,
                        'expires_at': exp_iso,
                        'courtesy': is_courtesy
                    }
                })
            finally:
                conn.close()
            return

        if path == '/api/admin/reset-user-password':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Solo administrador'})
                    return
                target_id = int(body.get('user_id') or 0)
                new_pw = (body.get('new_password') or '').strip()
                new_pin = (body.get('recovery_pin') or '').strip()
                if len(new_pw) < 6:
                    self.send_json(400, {'error': 'La nueva clave debe tener al menos 6 caracteres.'})
                    return
                if new_pin and len(new_pin) >= 4:
                    conn.execute(
                        "UPDATE users SET password_hash = ?, recovery_pin_hash = ? WHERE id = ? AND role != 'admin'",
                        (hash_password(new_pw), hash_password(new_pin), target_id)
                    )
                else:
                    conn.execute(
                        "UPDATE users SET password_hash = ? WHERE id = ? AND role != 'admin'",
                        (hash_password(new_pw), target_id)
                    )
                conn.execute('DELETE FROM sessions WHERE user_id = ?', (target_id,))
                conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path == '/api/admin/config':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Solo administrador'})
                    return
                updates = {}
                if 'platform_mp_token' in body and body['platform_mp_token'].strip():
                    updates['PLATFORM_MP_ACCESS_TOKEN'] = body['platform_mp_token'].strip()
                if 'platform_mp_pay_link' in body:
                    updates['PLATFORM_MP_PAY_LINK'] = sanitize_https_url(body['platform_mp_pay_link'])
                if 'public_base_url' in body:
                    updates['PUBLIC_BASE_URL'] = sanitize_https_url(body['public_base_url'], allow_local=not IS_POSTGRES)
                if 'trial_days' in body:
                    updates['TRIAL_DAYS'] = str(max(0, int(body['trial_days'] or 0)))
                if 'smtp_host' in body:
                    updates['SMTP_HOST'] = body['smtp_host'].strip()
                if 'smtp_port' in body and str(body['smtp_port']).strip():
                    updates['SMTP_PORT'] = str(max(1, min(65535, int(body['smtp_port']))))
                if 'smtp_user' in body:
                    updates['SMTP_USER'] = body['smtp_user'].strip()
                if 'smtp_pass' in body and body['smtp_pass'].strip():
                    updates['SMTP_PASS'] = body['smtp_pass'].strip()
                if 'google_client_id' in body:
                    updates['GOOGLE_CLIENT_ID'] = str(body['google_client_id'] or '').strip()[:200]
                save_config(updates, conn)
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path == '/api/admin/test-smtp':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Solo administrador'})
                    return
                cfg = load_config(conn)
                to_em = (body.get('to_email') or user['email'] or '').strip()
            finally:
                conn.close()
            try:
                ok = send_smtp_email(
                    cfg,
                    to_em,
                    'Prueba de Correo SMTP — VentaFlow POS',
                    '¡Excelente! Tu servidor de correo transaccional en VentaFlow POS quedó configurado y operativo.'
                )
                if not ok:
                    self.send_json(400, {'error': 'Completa primero Host, Puerto, Usuario y Contraseña SMTP y guarda.'})
                    return
                self.send_json(200, {'ok': True, 'sent_to': to_em})
            except Exception as e:
                self.send_json(502, {'error': f'No se pudo enviar correo SMTP: {e}'})
            return

        if path == '/api/admin/2fa/setup':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Solo administrador'})
                    return
                secret = generate_totp_secret()
                save_config({'ADMIN_TOTP_PENDING_SECRET': secret}, conn)
                issuer = 'VentaFlowPOS'
                label = user['email']
                otpauth = f"otpauth://totp/{issuer}:{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
                self.send_json(200, {'ok': True, 'secret': secret, 'otpauth_url': otpauth})
            finally:
                conn.close()
            return

        if path == '/api/admin/2fa/enable':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Solo administrador'})
                    return
                cfg = load_config(conn)
                pending = cfg.get('ADMIN_TOTP_PENDING_SECRET') or cfg.get('ADMIN_TOTP_SECRET') or ''
                code = str(body.get('code') or '').strip()
                if not pending or not verify_totp(pending, code):
                    self.send_json(400, {'error': 'Código de 6 dígitos inválido. Verifica la hora de tu celular e intenta nuevamente.'})
                    return
                save_config({'ADMIN_TOTP_SECRET': pending, 'ADMIN_TOTP_ENABLED': '1'}, conn)
                self.send_json(200, {'ok': True, 'totp_enabled': True})
            finally:
                conn.close()
            return

        if path == '/api/admin/2fa/disable':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Solo administrador'})
                    return
                cfg = load_config(conn)
                pw = str(body.get('password') or '')
                code = str(body.get('code') or '').strip()
                valid_pw = bool(pw) and verify_password(pw, user['password_hash'])
                valid_code = bool(code) and verify_totp(cfg.get('ADMIN_TOTP_SECRET') or '', code)
                if not (valid_pw or valid_code):
                    self.send_json(401, {'error': 'Ingresa tu contraseña de administrador o código 2FA actual para desactivarlo.'})
                    return
                save_config({'ADMIN_TOTP_ENABLED': '0'}, conn)
                self.send_json(200, {'ok': True, 'totp_enabled': False})
            finally:
                conn.close()
            return

        if path == '/api/admin/run-auto-backup':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Solo administrador'})
                    return
            finally:
                conn.close()
            out_fp = run_daily_auto_backup()
            self.send_json(200, {'ok': True, 'filename': os.path.basename(out_fp)})
            return

        if path == '/api/admin/platform-restore':
            conn = get_db()
            try:
                user = self.get_current_user(conn)
                if not user or user['role'] != 'admin':
                    self.send_json(403, {'error': 'Solo administrador'})
                    return
                snap = body.get('snapshot') if isinstance(body.get('snapshot'), dict) else body
                if not isinstance(snap, dict) or not isinstance(snap.get('users'), list):
                    self.send_json(400, {'error': 'Archivo de respaldo inválido.'})
                    return

                if isinstance(snap.get('settings'), dict) and snap['settings']:
                    save_config(snap['settings'], conn)

                uid_map = {}
                now_iso = utc_now().isoformat()
                for u in snap.get('users', []):
                    em = str(u.get('email') or '').strip().lower()
                    if not em or em.endswith('@ventaflow.internal'):
                        continue
                    old_id = u.get('id')
                    ex = conn.execute('SELECT id FROM users WHERE email = ?', (em,)).fetchone()
                    if ex:
                        real_id = ex['id']
                        conn.execute(
                            '''UPDATE users
                               SET password_hash = COALESCE(NULLIF(?, ''), password_hash),
                                   recovery_pin_hash = COALESCE(NULLIF(?, ''), recovery_pin_hash),
                                   store_name = COALESCE(NULLIF(?, ''), store_name),
                                   subscription_status = COALESCE(NULLIF(?, ''), subscription_status),
                                   subscription_expires_at = COALESCE(NULLIF(?, ''), subscription_expires_at),
                                   is_trial = ?,
                                   mp_last_payment_id = COALESCE(NULLIF(?, ''), mp_last_payment_id)
                               WHERE id = ?''',
                            (
                                u.get('password_hash') or '',
                                u.get('recovery_pin_hash') or '',
                                u.get('store_name') or '',
                                u.get('subscription_status') or 'active',
                                u.get('subscription_expires_at') or '',
                                int(u.get('is_trial') or 0),
                                u.get('mp_last_payment_id') or '',
                                real_id
                            )
                        )
                    else:
                        cur = conn.execute(
                            '''INSERT INTO users (email, password_hash, recovery_pin_hash, role, store_name, subscription_status, subscription_expires_at, is_trial, mp_last_payment_id, created_at)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                            (
                                em,
                                u.get('password_hash') or hash_password(secrets.token_urlsafe(12)),
                                u.get('recovery_pin_hash') or '',
                                u.get('role') or 'merchant',
                                u.get('store_name') or 'Mi Tienda',
                                u.get('subscription_status') or 'active',
                                u.get('subscription_expires_at') or now_iso,
                                int(u.get('is_trial') or 0),
                                u.get('mp_last_payment_id') or '',
                                u.get('created_at') or now_iso
                            )
                        )
                        real_id = cur.lastrowid
                    if old_id is not None:
                        uid_map[old_id] = real_id
                conn.commit()

                prof_cols = [
                    'name', 'slug', 'store_icon', 'logo_data_url', 'receipt_theme', 'app_palette',
                    'custom_color', 'business_mode', 'phone', 'address', 'origin_postal_code', 'origin_province',
                    'instagram', 'website', 'country_code', 'currency_code', 'currency_symbol', 'tax_label',
                    'tax_rate', 'bank_alias', 'bank_holder', 'external_pay_link', 'cash_on_delivery',
                    'transfer_discount_pct', 'auto_promo_type', 'auto_promo_pct', 'coupons_json',
                    'shipping_local_rate', 'shipping_regional_rate',
                    'shipping_patagonia_rate', 'shipping_flat_rate', 'shipping_branch_rate', 'free_shipping_min', 'allow_pickup',
                    'next_folio_number', 'receipt_footer_message', 'mp_access_token',
                    'ca_api_user', 'ca_api_pass', 'ca_agreement', 'staff_pin',
                    'voice_accent', 'voice_template', 'voice_enabled'
                ]
                for sp in snap.get('store_profiles', []):
                    real_uid = uid_map.get(sp.get('user_id'))
                    if not real_uid:
                        continue
                    sp_copy = dict(sp)
                    mp_plain = sp_copy.pop('_mp_plain', '') or ''
                    sp_copy['mp_access_token'] = encrypt_secret(mp_plain, conn) if mp_plain else ''
                    ca_plain = sp_copy.pop('_ca_plain', '') or ''
                    sp_copy['ca_api_pass'] = encrypt_secret(ca_plain, conn) if ca_plain else ''
                    sp_copy['slug'] = ensure_unique_slug(conn, sp_copy.get('slug') or sp_copy.get('name') or 'tienda', real_uid)
                    ex_p = conn.execute('SELECT user_id, mp_access_token FROM store_profiles WHERE user_id = ?', (real_uid,)).fetchone()
                    if ex_p and not sp_copy['mp_access_token'] and ex_p['mp_access_token']:
                        sp_copy['mp_access_token'] = ex_p['mp_access_token']
                    vals = [sp_copy.get(col) for col in prof_cols]
                    if ex_p:
                        set_sql = ', '.join(f"{col} = ?" for col in prof_cols)
                        conn.execute(f"UPDATE store_profiles SET {set_sql} WHERE user_id = ?", vals + [real_uid])
                    else:
                        ph = ', '.join(['?'] * (len(prof_cols) + 1))
                        conn.execute(f"INSERT INTO store_profiles (user_id, {', '.join(prof_cols)}) VALUES ({ph})", [real_uid] + vals)
                conn.commit()

                for p in snap.get('products', []):
                    real_uid = uid_map.get(p.get('user_id'))
                    if not real_uid or not p.get('id'):
                        continue
                    conn.execute(
                        '''INSERT OR IGNORE INTO products (id, user_id, name, description, price, compare_price, cost_price, category, stock, min_stock, barcode, sku, image_url, gallery_json, wholesale_min_qty, wholesale_price, variants_json, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        (
                            p['id'], real_uid, p.get('name') or 'Producto', p.get('description') or '',
                            float(p.get('price') or 0), float(p.get('compare_price') or 0), float(p.get('cost_price') or 0),
                            p.get('category') or 'General', int(p.get('stock') or 0), int(p.get('min_stock') or 3),
                            p.get('barcode') or '', p.get('sku') or '', p.get('image_url') or '',
                            p.get('gallery_json') or '[]', int(p.get('wholesale_min_qty') or 0),
                            float(p.get('wholesale_price') or 0), p.get('variants_json') or '[]',
                            p.get('created_at') or now_iso
                        )
                    )

                for c_row in snap.get('customers', []):
                    real_uid = uid_map.get(c_row.get('user_id'))
                    if not real_uid or not c_row.get('id'):
                        continue
                    conn.execute(
                        '''INSERT OR IGNORE INTO customers (id, user_id, name, phone, address, postal_code, city, province, handle, notes, orders_count, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        (
                            c_row['id'], real_uid, c_row.get('name') or 'Cliente', c_row.get('phone') or '',
                            c_row.get('address') or '', c_row.get('postal_code') or '', c_row.get('city') or '',
                            c_row.get('province') or '', c_row.get('handle') or '', c_row.get('notes') or '',
                            int(c_row.get('orders_count') or 1), c_row.get('created_at') or now_iso
                        )
                    )

                for o in snap.get('orders', []):
                    real_uid = uid_map.get(o.get('user_id'))
                    if not real_uid or not o.get('id') or not o.get('tracking_code'):
                        continue
                    conn.execute(
                        '''INSERT OR IGNORE INTO orders (id, user_id, tracking_code, folio_number, customer_name, customer_phone, customer_address, customer_postal_code, customer_city, customer_province, branch_name, customer_handle, items_json, subtotal, discount_amount, discount_label, shipping_cost, tax_amount, total, total_cost, net_profit, payment_status, payment_method, mp_payment_id, mp_payment_link, transfer_proof_url, transfer_reference, delivery_method, dispatch_status, shipping_carrier, shipping_tracking, timeline_json, notes, source, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        (
                            o['id'], real_uid, o['tracking_code'], o.get('folio_number') or '1001',
                            o.get('customer_name') or 'Cliente', o.get('customer_phone') or '',
                            o.get('customer_address') or '', o.get('customer_postal_code') or '',
                            o.get('customer_city') or '', o.get('customer_province') or '',
                            o.get('branch_name') or '', o.get('customer_handle') or '',
                            o.get('items_json') or '[]', float(o.get('subtotal') or 0),
                            float(o.get('discount_amount') or 0), o.get('discount_label') or '',
                            float(o.get('shipping_cost') or 0), float(o.get('tax_amount') or 0),
                            float(o.get('total') or 0), float(o.get('total_cost') or 0),
                            float(o.get('net_profit') or 0), o.get('payment_status') or 'pending',
                            o.get('payment_method') or 'mercadopago', o.get('mp_payment_id') or '',
                            o.get('mp_payment_link') or '', o.get('transfer_proof_url') or '',
                            o.get('transfer_reference') or '', o.get('delivery_method') or 'delivery',
                            o.get('dispatch_status') or 'to_prepare', o.get('shipping_carrier') or '',
                            o.get('shipping_tracking') or '', o.get('timeline_json') or '[]',
                            o.get('notes') or '', o.get('source') or 'pos', o.get('created_at') or now_iso
                        )
                    )

                for ex_r in snap.get('expenses', []):
                    real_uid = uid_map.get(ex_r.get('user_id'))
                    if not real_uid or not ex_r.get('id'):
                        continue
                    conn.execute(
                        '''INSERT OR IGNORE INTO expenses (id, user_id, category, description, amount, expense_date, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?)''',
                        (
                            ex_r['id'], real_uid, ex_r.get('category') or 'Operativo',
                            ex_r.get('description') or 'Gasto', float(ex_r.get('amount') or 0),
                            ex_r.get('expense_date') or now_iso[:10], ex_r.get('created_at') or now_iso
                        )
                    )

                for sp_pay in snap.get('subscription_payments', []):
                    real_uid = uid_map.get(sp_pay.get('user_id'))
                    if not real_uid or not sp_pay.get('mp_payment_id'):
                        continue
                    conn.execute(
                        '''INSERT OR IGNORE INTO subscription_payments (user_id, mp_payment_id, amount, status, raw_json, created_at)
                           VALUES (?, ?, ?, ?, ?, ?)''',
                        (
                            real_uid, str(sp_pay['mp_payment_id']), float(sp_pay.get('amount') or 0),
                            sp_pay.get('status') or 'approved', sp_pay.get('raw_json') or '{}',
                            sp_pay.get('created_at') or now_iso
                        )
                    )
                conn.commit()
                self.send_json(200, {'ok': True, 'restored_users': len(uid_map)})
            finally:
                conn.close()
            return

        self.send_json(404, {'error': 'Ruta no encontrada'})

    def do_PUT(self):
        try:
            self._do_PUT()
        except (ValueError, TypeError, OverflowError):
            self.send_json(400, {'error': 'Formato de datos o valor numérico inválido.'})

    def _do_PUT(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if not self.check_global_shield(path):
            return
        if not self.verify_mutation_security(path, require_json_if_body=True):
            return

        try:
            body = self.read_json_body()
        except PayloadTooLargeError:
            self.send_json(413, {'error': 'El tamaño de la solicitud supera el límite permitido.'})
            return

        if path == '/api/store/profile':
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                # Re-autenticación obligatoria al modificar datos sensibles de cobro YA configurados (v20.1)
                ex_prof = conn.execute('SELECT bank_alias, bank_holder, external_pay_link, mp_access_token, mp_webhook_secret FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                if ex_prof:
                    cur_alias = (ex_prof['bank_alias'] or '').strip()
                    cur_holder = (ex_prof['bank_holder'] or '').strip()
                    cur_ext = (ex_prof['external_pay_link'] or '').strip()
                    cur_mp = decrypt_secret(ex_prof['mp_access_token'] or '', conn).strip()
                    cur_wh = decrypt_secret((ex_prof['mp_webhook_secret'] if 'mp_webhook_secret' in ex_prof.keys() else '') or '', conn).strip()
                    changing_sensitive = False
                    if cur_alias and 'bank_alias' in body and str(body['bank_alias'] or '').strip() != cur_alias:
                        changing_sensitive = True
                    if cur_holder and 'bank_holder' in body and str(body['bank_holder'] or '').strip() != cur_holder:
                        changing_sensitive = True
                    if cur_ext and 'external_pay_link' in body and sanitize_https_url(body['external_pay_link']) != cur_ext:
                        changing_sensitive = True
                    if cur_mp and (body.get('clear_mp_token') is True or (str(body.get('mp_access_token') or '').strip() and str(body.get('mp_access_token') or '').strip() != cur_mp)):
                        changing_sensitive = True
                    if cur_wh and 'mp_webhook_secret' in body and str(body.get('mp_webhook_secret') or '').strip() != cur_wh:
                        changing_sensitive = True
                    if changing_sensitive:
                        cur_pw = str(body.get('current_password') or '')
                        if not cur_pw or not verify_password(cur_pw, user['password_hash']):
                            self.send_json(403, {'error': 'Por seguridad, ingresá tu contraseña actual para modificar tus datos de cobro.', 'requires_password': True})
                            return

                if 'slug' in body and str(body['slug']).strip():
                    body['slug'] = ensure_unique_slug(conn, str(body['slug']), user['id'])
                if 'external_pay_link' in body:
                    body['external_pay_link'] = sanitize_https_url(body['external_pay_link'])
                if 'website' in body:
                    body['website'] = sanitize_https_url(body['website'])
                if 'logo_data_url' in body:
                    body['logo_data_url'] = sanitize_image_src(body['logo_data_url'], max_len=1_000_000)

                if body.get('clear_mp_token') is True:
                    body['mp_access_token'] = ''
                elif 'mp_access_token' in body:
                    tok = str(body['mp_access_token'] or '').strip()
                    if tok:
                        body['mp_access_token'] = encrypt_secret(tok, conn)
                    else:
                        del body['mp_access_token']

                if body.get('clear_ca_pass') is True:
                    body['ca_api_pass'] = ''
                elif 'ca_api_pass' in body:
                    ca_pw = str(body['ca_api_pass'] or '').strip()
                    if ca_pw:
                        body['ca_api_pass'] = encrypt_secret(ca_pw, conn)
                    else:
                        del body['ca_api_pass']

                if 'auto_promo_type' in body:
                    apt = str(body['auto_promo_type'] or 'none').strip().lower()
                    body['auto_promo_type'] = apt if apt in ('none', '2x1', '3x2', 'second_unit_pct', 'pct') else 'none'
                if 'auto_promo_pct' in body:
                    body['auto_promo_pct'] = max(0.0, min(100.0, float(body['auto_promo_pct'] or 0)))
                if 'auto_promo_scope' in body:
                    aps = str(body['auto_promo_scope'] or 'cart_lowest').strip().lower()
                    body['auto_promo_scope'] = aps if aps in ('cart_lowest', 'same_product') else 'cart_lowest'
                if 'wholesale_cart_min_qty' in body:
                    body['wholesale_cart_min_qty'] = max(0, int(body['wholesale_cart_min_qty'] or 0))
                if 'wholesale_cart_min_amount' in body:
                    body['wholesale_cart_min_amount'] = max(0.0, float(body['wholesale_cart_min_amount'] or 0))
                if 'unpaid_cancel_hours' in body:
                    body['unpaid_cancel_hours'] = max(0, min(168, int(body['unpaid_cancel_hours'] or 0)))
                if 'mp_fee_pct' in body:
                    body['mp_fee_pct'] = round(max(0.0, min(30.0, float(body['mp_fee_pct'] or 0))), 2)

                if 'coupons' in body and isinstance(body['coupons'], list):
                    clean_coupons = []
                    valid_ctypes = ('pct', 'free_shipping', 'fixed', '2x1', '3x2', 'second_unit_pct', 'referral')
                    for c in body['coupons'][:50]:
                        code_c = re.sub(r'[^A-Z0-9\-_]', '', str(c.get('code') or '').strip().upper())[:24]
                        ctype_c = str(c.get('type') or 'pct').strip().lower()
                        if ctype_c not in valid_ctypes:
                            ctype_c = 'pct'
                        pct_c = max(0.0, min(100.0 if ctype_c == 'second_unit_pct' else 90.0, float(c.get('pct') or 0)))
                        amt_c = max(0.0, float(c.get('amount') or 0))
                        min_c = round(max(0.0, float(c.get('min_amount') or 0)), 2)
                        scope_c = str(c.get('scope') or 'cart_lowest').strip().lower()
                        if scope_c not in ('cart_lowest', 'same_product'):
                            scope_c = 'cart_lowest'
                        ref_c = str(c.get('referrer_name') or '').strip()[:60]
                        uses_c = max(0, int(c.get('uses_count') or 0))
                        if not code_c:
                            continue
                        entry = {
                            'code': code_c, 'type': ctype_c, 'pct': 0, 'amount': 0,
                            'min_amount': min_c, 'scope': scope_c, 'referrer_name': ref_c,
                            'commission_pct': round(max(0.0, min(50.0, float(c.get('commission_pct') or 0))), 2),
                            'referral_sales_total': round(max(0.0, float(c.get('referral_sales_total') or 0)), 2),
                            'commission_paid': round(max(0.0, float(c.get('commission_paid') or 0)), 2),
                            'max_uses': max(0, int(c.get('max_uses') or 0)),
                            'expires_at': str(c.get('expires_at') or '').strip()[:32],
                            'one_per_customer': bool(c.get('one_per_customer', False)),
                            'uses_count': uses_c, 'active': bool(c.get('active', True))
                        }
                        if ctype_c in ('free_shipping', '2x1', '3x2'):
                            clean_coupons.append(entry)
                        elif ctype_c == 'fixed' and amt_c > 0:
                            entry['amount'] = round(amt_c, 2)
                            clean_coupons.append(entry)
                        elif ctype_c == 'second_unit_pct' and pct_c > 0:
                            entry['pct'] = pct_c
                            clean_coupons.append(entry)
                        elif ctype_c == 'referral':
                            entry['pct'] = pct_c
                            clean_coupons.append(entry)
                        elif pct_c > 0:
                            entry['type'] = 'pct'
                            entry['pct'] = pct_c
                            clean_coupons.append(entry)
                    body['coupons_json'] = json.dumps(clean_coupons, ensure_ascii=False)

                fields = [
                    'name', 'slug', 'store_icon', 'logo_data_url', 'receipt_theme', 'app_palette',
                    'custom_color', 'business_mode', 'phone', 'address', 'origin_postal_code', 'origin_province',
                    'instagram', 'website', 'country_code', 'currency_code', 'currency_symbol',
                    'tax_label', 'tax_rate', 'bank_alias', 'bank_holder', 'external_pay_link',
                    'cash_on_delivery', 'transfer_discount_pct', 'auto_promo_type', 'auto_promo_pct', 'auto_promo_scope',
                    'wholesale_cart_min_qty', 'wholesale_cart_min_amount', 'wholesale_rules_json', 'unpaid_cancel_hours', 'mp_fee_pct', 'coupons_json', 'categories_json',
                    'shipping_local_rate', 'shipping_regional_rate', 'shipping_patagonia_rate', 'shipping_flat_rate',
                    'shipping_branch_rate', 'free_shipping_min',
                    'allow_pickup', 'auto_correo_shipping', 'next_folio_number', 'receipt_footer_message', 'mp_access_token', 'mp_webhook_secret',
                    'pkg_height_cm', 'pkg_width_cm', 'pkg_length_cm',
                    'ca_api_user', 'ca_api_pass', 'ca_agreement',
                    'staff_pin', 'voice_accent', 'voice_template'
                ]
                set_clauses = []
                values = []
                for f in fields:
                    if f in body:
                        set_clauses.append(f"{f} = ?")
                        values.append(body[f])
                if set_clauses:
                    values.append(user['id'])
                    conn.execute(f"UPDATE store_profiles SET {', '.join(set_clauses)} WHERE user_id = ?", values)
                    if 'name' in body and body['name']:
                        conn.execute('UPDATE users SET store_name = ? WHERE id = ?', (str(body['name'])[:80], user['id']))
                    conn.commit()
                profile = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                self.send_json(200, {'profile': sanitize_profile_for_client(profile, conn, is_staff=False)})
            finally:
                conn.close()
            return

        if path.startswith('/api/products/'):
            pid = path.split('/')[-1]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                variants = body.get('variants') if isinstance(body.get('variants'), list) else None
                stock_val = max(0, int(body.get('stock') or 0))
                if variants is not None and len(variants) > 0:
                    stock_val = sum(max(0, int(v.get('stock') or 0)) for v in variants)

                existing = conn.execute('SELECT description, compare_price, wholesale_min_qty, wholesale_price, wholesale_tiers_json, category, subcategory, categories_json, weight_grams, image_url, gallery_json, variants_json, bundle_items_json FROM products WHERE id = ? AND user_id = ?', (pid, user['id'])).fetchone()
                if not existing:
                    self.send_json(404, {'error': 'Producto no encontrado'})
                    return

                raw_img_in = str(body.get('image_url') or '') if 'image_url' in body else None
                if raw_img_in is None or raw_img_in.startswith('/api/public/media/product/'):
                    img_url = existing['image_url']
                else:
                    img_url = sanitize_image_src(raw_img_in)
                var_json = json.dumps(variants, ensure_ascii=False) if variants is not None else existing['variants_json']
                if 'gallery' in body and isinstance(body['gallery'], list):
                    try:
                        ex_gal_list = json.loads(existing['gallery_json'] or '[]')
                        if not isinstance(ex_gal_list, list):
                            ex_gal_list = []
                    except Exception:
                        ex_gal_list = []
                    clean_gal = []
                    for gx in body['gallery']:
                        gx_s = str(gx or '')
                        m_ref = re.match(r'^/api/public/media/product/[^/]+/gallery/(\d+)', gx_s)
                        if m_ref:
                            gi = int(m_ref.group(1))
                            if 0 <= gi < len(ex_gal_list):
                                clean_gal.append(ex_gal_list[gi])
                        else:
                            sg = sanitize_image_src(gx_s)
                            if sg:
                                clean_gal.append(sg)
                    gal_json = json.dumps(clean_gal[:4], ensure_ascii=False)
                else:
                    gal_json = existing['gallery_json'] or '[]'
                desc_val = (body.get('description') or '').strip()[:600] if 'description' in body else (existing['description'] or '')
                comp_val = max(0.0, float(body.get('compare_price') or 0)) if 'compare_price' in body else float(existing['compare_price'] or 0)
                if 'wholesale_tiers' in body and isinstance(body['wholesale_tiers'], list):
                    wt_tiers, w_min_val, w_price_val = sanitize_wholesale_tiers(body['wholesale_tiers'], body.get('wholesale_min_qty') or 0, body.get('wholesale_price') or 0)
                    wt_json = json.dumps(wt_tiers, ensure_ascii=False)
                else:
                    w_min_val = max(0, int(body.get('wholesale_min_qty') or 0)) if 'wholesale_min_qty' in body else int(existing['wholesale_min_qty'] or 0)
                    w_price_val = max(0.0, float(body.get('wholesale_price') or 0)) if 'wholesale_price' in body else float(existing['wholesale_price'] or 0)
                    try:
                        ex_wt = json.loads((existing['wholesale_tiers_json'] if 'wholesale_tiers_json' in existing.keys() else '[]') or '[]')
                    except Exception:
                        ex_wt = []
                    wt_tiers, _, _ = sanitize_wholesale_tiers(ex_wt if not ('wholesale_min_qty' in body or 'wholesale_price' in body) else [], w_min_val, w_price_val)
                    wt_json = json.dumps(wt_tiers, ensure_ascii=False)

                prod_name = (body.get('name') or '').strip()[:140]
                if not prod_name:
                    self.send_json(400, {'error': 'Ingresa el nombre del producto.'})
                    return

                subcat_val = (body.get('subcategory') or '').strip()[:60] if 'subcategory' in body else (existing['subcategory'] if 'subcategory' in existing.keys() else '')
                raw_cat_in = (body.get('category') or existing['category'] or 'General').strip()[:60]
                if 'categories' in body and isinstance(body['categories'], list):
                    pcats_list, prim_cat, prim_sub = sanitize_product_categories(body['categories'], raw_cat_in, subcat_val)
                else:
                    try:
                        ex_pcats = json.loads((existing['categories_json'] if 'categories_json' in existing.keys() else '[]') or '[]')
                    except Exception:
                        ex_pcats = []
                    extra_only = ex_pcats[1:] if isinstance(ex_pcats, list) and len(ex_pcats) > 1 else []
                    pcats_list, prim_cat, prim_sub = sanitize_product_categories(extra_only, raw_cat_in, subcat_val)
                weight_val = max(1, min(50000, int(body.get('weight_grams') or 20))) if 'weight_grams' in body else (int(existing['weight_grams'] or 20) if 'weight_grams' in existing.keys() else 20)
                if 'bundle_items' in body and isinstance(body['bundle_items'], list):
                    clean_bundle_u = [{'product_id': str(b.get('product_id') or '').strip()[:40], 'qty': max(1, min(99, int(b.get('qty') or 1)))} for b in body['bundle_items'][:20] if str(b.get('product_id') or '').strip() and str(b.get('product_id') or '').strip() != pid]
                    bundle_json_val = json.dumps(clean_bundle_u, ensure_ascii=False)
                else:
                    bundle_json_val = (existing['bundle_items_json'] if 'bundle_items_json' in existing.keys() else '[]') or '[]'
                conn.execute(
                    '''UPDATE products
                       SET name = ?, description = ?, price = ?, compare_price = ?, wholesale_min_qty = ?, wholesale_price = ?, wholesale_tiers_json = ?, cost_price = ?, category = ?, subcategory = ?, categories_json = ?, weight_grams = ?, stock = ?, min_stock = ?, barcode = ?, sku = ?, image_url = ?, gallery_json = ?, variants_json = ?, bundle_items_json = ?
                       WHERE id = ? AND user_id = ?''',
                    (
                        prod_name,
                        desc_val,
                        max(0.0, float(body.get('price') or 0)),
                        comp_val,
                        w_min_val,
                        w_price_val,
                        wt_json,
                        max(0.0, float(body.get('cost_price') or 0)),
                        prim_cat,
                        prim_sub or '',
                        json.dumps(pcats_list, ensure_ascii=False),
                        weight_val,
                        stock_val,
                        max(0, int(body.get('min_stock') or 3)),
                        (body.get('barcode') or '').strip()[:64],
                        (body.get('barcode') or '').strip()[:64],
                        img_url or '',
                        gal_json,
                        var_json or '[]',
                        bundle_json_val,
                        pid, user['id']
                    )
                )
                conn.commit()
                prod = conn.execute('SELECT * FROM products WHERE id = ? AND user_id = ?', (pid, user['id'])).fetchone()
                self.send_json(200, {'product': dict(prod) if prod else None})
            finally:
                conn.close()
            return

        self.send_json(404, {'error': 'Ruta no encontrada'})

    def do_PATCH(self):
        try:
            self._do_PATCH()
        except (ValueError, TypeError, OverflowError):
            self.send_json(400, {'error': 'Formato de datos o valor numérico inválido.'})

    def _do_PATCH(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if not self.check_global_shield(path):
            return
        if not self.verify_mutation_security(path, require_json_if_body=True):
            return

        try:
            body = self.read_json_body()
        except PayloadTooLargeError:
            self.send_json(413, {'error': 'Solicitud demasiado grande.'})
            return

        if path.startswith('/api/products/'):
            pid = path.split('/')[-1]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                if 'stock_delta' in body:
                    prod = conn.execute('SELECT stock FROM products WHERE id = ? AND user_id = ?', (pid, user['id'])).fetchone()
                    if prod:
                        new_st = max(0, int(prod['stock']) + int(body['stock_delta']))
                        conn.execute('UPDATE products SET stock = ? WHERE id = ? AND user_id = ?', (new_st, pid, user['id']))
                        conn.commit()
                elif 'stock' in body:
                    conn.execute('UPDATE products SET stock = ? WHERE id = ? AND user_id = ?', (max(0, int(body['stock'])), pid, user['id']))
                    conn.commit()
                prod = conn.execute('SELECT * FROM products WHERE id = ? AND user_id = ?', (pid, user['id'])).fetchone()
                self.send_json(200, {'product': dict(prod) if prod else None})
            finally:
                conn.close()
            return

        if path.startswith('/api/orders/'):
            oid = path.split('/')[-1]
            conn = get_db()
            try:
                user, scope = self.require_active_user(conn)
                if not user:
                    return
                is_staff = (scope == 'staff' and user['role'] != 'admin')
                existing = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (oid, user['id'])).fetchone()
                if not existing:
                    self.send_json(404, {'error': 'Pedido no encontrado'})
                    return

                if 'payment_status' in body and body['payment_status'] not in ('pending', 'paid', 'cancelled'):
                    self.send_json(400, {'error': 'Estado de pago inválido.'})
                    return
                if 'dispatch_status' in body:
                    if body['dispatch_status'] not in ('to_prepare', 'preparing', 'packed', 'dispatched', 'at_branch', 'delivered', 'cancelled'):
                        self.send_json(400, {'error': 'Estado logístico inválido.'})
                        return
                    if is_staff and body['dispatch_status'] == 'cancelled':
                        self.send_json(403, {'error': 'Solo el titular puede anular pedidos.'})
                        return

                tl_json = existing['timeline_json'] or '[]'
                extra_branch_ts = None
                notify_stage = ''
                notify_det = ''
                if not is_staff and 'payment_status' in body and body['payment_status'] == 'paid' and existing['payment_status'] != 'paid':
                    tl_json = append_timeline_event(tl_json, 'paid', 'Abono verificado y aprobado por la tienda', '')
                if 'dispatch_status' in body and body['dispatch_status'] != existing['dispatch_status']:
                    st = body['dispatch_status']
                    carrier = str(body.get('shipping_carrier') or existing['shipping_carrier'] or '').strip()
                    trk = str(body.get('shipping_tracking') or existing['shipping_tracking'] or '').strip()
                    if st == 'preparing':
                        tl_json = append_timeline_event(tl_json, 'preparing', 'Armando tu pedido en este momento', '')
                    elif st == 'packed':
                        tl_json = append_timeline_event(tl_json, 'packed', 'Paquete preparado y empacado', 'Listo para despacho')
                        notify_stage = 'packed'
                    elif st == 'dispatched':
                        det = ' — '.join(x for x in [carrier, f"Guía: {trk}" if trk else ''] if x)
                        tl_json = append_timeline_event(tl_json, 'dispatched', 'Paquete despachado en correo / transporte', det)
                        notify_stage = 'dispatched'
                        notify_det = det
                    elif st == 'at_branch':
                        det = ' — '.join(x for x in [carrier or 'Correo Argentino', f"Guía: {trk}" if trk else '', existing['branch_name'] or ''] if x)
                        tl_json = append_timeline_event(tl_json, 'at_branch', '¡Llegó a Sucursal Correo Argentino! Listo para retirar con DNI', det)
                        extra_branch_ts = utc_now().isoformat()
                        notify_stage = 'at_branch'
                        notify_det = det
                    elif st == 'delivered':
                        tl_json = append_timeline_event(tl_json, 'delivered', 'Paquete entregado', '')
                        notify_stage = 'delivered'

                allowed = [
                    'payment_status', 'dispatch_status', 'shipping_carrier', 'shipping_tracking',
                    'customer_address', 'customer_postal_code', 'customer_city', 'customer_province', 'branch_name', 'notes'
                ]
                if is_staff:
                    allowed = [f for f in allowed if f != 'payment_status']
                set_clauses = ['timeline_json = ?']
                values = [tl_json]
                if extra_branch_ts:
                    set_clauses.append('branch_arrived_at = ?')
                    values.append(extra_branch_ts)
                for f in allowed:
                    if f in body:
                        set_clauses.append(f"{f} = ?")
                        values.append(str(body[f])[:220])
                values.extend([oid, user['id']])
                conn.execute(f"UPDATE orders SET {', '.join(set_clauses)} WHERE id = ? AND user_id = ?", values)
                conn.commit()
                order = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (oid, user['id'])).fetchone()
                if order:
                    notify_order_realtime(order['tracking_code'])
                    if notify_stage == 'at_branch':
                        send_web_push_async(tracking_code=order['tracking_code'], title='📍 ¡Tu paquete llegó a la Sucursal!', body=f"Retira tu pedido {order['folio_number']} en Correo Argentino con DNI y guía {order['shipping_tracking'] or ''}.", url=f"/seguimiento.html?code={order['tracking_code']}", tag=f"vf-{order['tracking_code']}")
                    elif body.get('payment_status') == 'paid':
                        send_web_push_async(tracking_code=order['tracking_code'], title='✅ ¡Pago confirmado!', body=f"Tu pedido {order['folio_number']} ya pasó al empaquetado en vivo.", url=f"/seguimiento.html?code={order['tracking_code']}", tag=f"vf-{order['tracking_code']}")
                if notify_stage and order and ('customer_email' in order.keys()) and order['customer_email']:
                    prof = conn.execute('SELECT name FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
                    b_url = self.get_base_url(conn)
                    send_stage_notification_async(order['customer_email'], prof['name'] if prof else 'Tienda', order['folio_number'], order['tracking_code'], notify_stage, f"{b_url}/seguimiento.html?code={order['tracking_code']}", notify_det)
                self.send_json(200, {'order': dict(order) if order else None})
            finally:
                conn.close()
            return

        self.send_json(404, {'error': 'Ruta no encontrada'})

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if not self.check_global_shield(path):
            return
        if not self.verify_mutation_security(path, require_json_if_body=False):
            return

        if path.startswith('/api/v20/'):
            v20_ctx = {'get_db': get_db, 'encrypt_secret': encrypt_secret, 'decrypt_secret': decrypt_secret, 'load_config': load_config, 'append_timeline_event': append_timeline_event}
            if handle_v20_delete(self, path, v20_ctx):
                return

        if path.startswith('/api/products/'):
            pid = path.split('/')[-1]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                conn.execute('DELETE FROM products WHERE id = ? AND user_id = ?', (pid, user['id']))
                conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path.startswith('/api/expenses/'):
            eid = path.split('/')[-1]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn, owner_only=True)
                if not user:
                    return
                conn.execute('DELETE FROM expenses WHERE id = ? AND user_id = ?', (eid, user['id']))
                conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path.startswith('/api/abandoned-carts/'):
            aid = path.split('/')[-1]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                conn.execute('DELETE FROM abandoned_carts WHERE id = ? AND user_id = ?', (aid, user['id']))
                conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        if path.startswith('/api/waitlist/'):
            wid = path.split('/')[-1]
            conn = get_db()
            try:
                user, _ = self.require_active_user(conn)
                if not user:
                    return
                conn.execute('DELETE FROM stock_waitlist WHERE id = ? AND user_id = ?', (wid, user['id']))
                conn.commit()
                self.send_json(200, {'ok': True})
            finally:
                conn.close()
            return

        self.send_json(404, {'error': 'Ruta no encontrada'})


class BoundedThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, server_address, RequestHandlerClass, max_workers=64):
        self._worker_sem = threading.BoundedSemaphore(max_workers)
        super().__init__(server_address, RequestHandlerClass)

    def process_request_thread(self, request, client_address):
        acquired = self._worker_sem.acquire(timeout=5.0)
        if not acquired:
            try:
                self.shutdown_request(request)
            except Exception:
                pass
            return
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_sem.release()


def run():
    init_db()
    start_keepalive_daemon()
    with BoundedThreadingTCPServer(("", PORT), SaaSHandler, max_workers=64) as httpd:
        print("=" * 66)
        print(f"[OK] VENTAFLOW POS SaaS v9.0 FORTRESS ACTIVO en http://localhost:{PORT}")
        print("Motor DB:", "PostgreSQL (ThreadedPool)" if IS_POSTGRES else f"SQLite WAL ({DB_PATH})")
        print("=" * 66)
        httpd.serve_forever()


if __name__ == "__main__":
    run()
