"""
VentaFlow POS v20 — Integración Oficial con Mercado Libre (OAuth 2.0 + Catálogo + Stock + Órdenes + Webhooks).
Respeta estrictamente las APIs oficiales vigentes de api.mercadolibre.com,
aislamiento multi-comercio, idempotencia y reglas de stock de seguridad.
"""
import json
import secrets
import urllib.parse
import urllib.request
import urllib.error
from datetime import datetime, timedelta, timezone


ML_AUTH_BASE = 'https://auth.mercadolibre.com.ar/authorization'
ML_API_BASE = 'https://api.mercadolibre.com'


def utc_now():
    return datetime.now(timezone.utc)


def build_ml_oauth_url(client_id: str, redirect_uri: str, state_token: str) -> str:
    params = urllib.parse.urlencode({
        'response_type': 'code',
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'state': state_token,
    })
    return f"{ML_AUTH_BASE}?{params}"


def ml_api_request(method: str, path: str, access_token: str = '', payload=None, form_data: dict = None, timeout: int = 15):
    url = path if path.startswith('http') else f"{ML_API_BASE}{path}"
    headers = {'User-Agent': 'VentaFlowPOS-ML/20.0'}
    if access_token:
        headers['Authorization'] = f"Bearer {access_token}"
    if form_data is not None:
        data = urllib.parse.urlencode(form_data).encode('utf-8')
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    elif payload is not None:
        data = json.dumps(payload).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    else:
        data = None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode('utf-8') or '{}')


def exchange_ml_oauth_code(client_id: str, client_secret: str, code: str, redirect_uri: str) -> dict:
    _, data = ml_api_request('POST', '/oauth/token', form_data={
        'grant_type': 'authorization_code',
        'client_id': client_id,
        'client_secret': client_secret,
        'code': code,
        'redirect_uri': redirect_uri,
    })
    return data


def refresh_ml_token(client_id: str, client_secret: str, refresh_token: str) -> dict:
    _, data = ml_api_request('POST', '/oauth/token', form_data={
        'grant_type': 'refresh_token',
        'client_id': client_id,
        'client_secret': client_secret,
        'refresh_token': refresh_token,
    })
    return data


def compute_ml_publishable_stock(internal_stock: int, safety_stock: int = 0) -> int:
    """Aplica regla de stock de seguridad para prevenir sobreventas en Mercado Libre."""
    return max(0, int(internal_stock or 0) - max(0, int(safety_stock or 0)))


def sync_product_stock_to_ml(conn, user_id: int, product_id: str, new_internal_stock: int,
                             decrypt_fn, log_event_fn=None) -> dict:
    """
    Sincroniza el stock de un producto interno con todas sus publicaciones vinculadas en Mercado Libre.
    Nunca falla la venta interna si ML no responde; registra el error para reintento seguro.
    """
    acct = conn.execute("SELECT * FROM ml_accounts WHERE user_id = ? AND status = 'connected'", (user_id,)).fetchone()
    if not acct or not int(acct['auto_sync_stock'] or 0):
        return {'synced': 0, 'skipped': True}
    access_token = decrypt_fn(acct['access_token_enc'], conn)
    if not access_token:
        return {'synced': 0, 'error': 'Token ML no disponible'}
    listings = conn.execute(
        'SELECT * FROM ml_listings WHERE user_id = ? AND product_id = ?',
        (user_id, product_id)
    ).fetchall()
    if not listings:
        return {'synced': 0}

    pub_qty = compute_ml_publishable_stock(new_internal_stock, int(acct['safety_stock'] or 0))
    synced = 0
    errors = []
    now_iso = utc_now().isoformat()
    for ls in listings:
        try:
            ml_api_request('PUT', f"/items/{ls['ml_item_id']}", access_token=access_token, payload={'available_quantity': pub_qty})
            conn.execute(
                "UPDATE ml_listings SET available_quantity = ?, sync_error = '', last_synced_at = ? WHERE id = ?",
                (pub_qty, now_iso, ls['id'])
            )
            synced += 1
        except Exception as e:
            err_msg = str(e)[:180]
            conn.execute('UPDATE ml_listings SET sync_error = ? WHERE id = ?', (err_msg, ls['id']))
            errors.append({'ml_item_id': ls['ml_item_id'], 'error': err_msg})
            if log_event_fn:
                log_event_fn(conn, user_id, 'mercadolibre', 'error', 'stock_sync_failed', f"Error sincronizando {ls['ml_item_id']}", {'error': err_msg})
    conn.commit()
    return {'synced': synced, 'errors': errors}


def import_ml_order_idempotent(conn, user_id: int, ml_order: dict, next_folio_fn, append_tl_fn) -> dict:
    """
    Importa una orden oficial de Mercado Libre en `orders` y `ml_order_links` de forma idempotente.
    No asume que una orden equivale a pago acreditado: verifica `payments[].status == 'approved'`.
    """
    ml_oid = str(ml_order.get('id') or '').strip()
    if not ml_oid:
        return {'ok': False, 'error': 'ID de orden ML inválido'}
    existing = conn.execute('SELECT * FROM ml_order_links WHERE user_id = ? AND ml_order_id = ?', (user_id, ml_oid)).fetchone()
    if existing:
        return {'ok': True, 'duplicate': True, 'order_id': existing['order_id']}

    buyer = ml_order.get('buyer') or {}
    buyer_name = (f"{buyer.get('first_name') or ''} {buyer.get('last_name') or ''}".strip() or buyer.get('nickname') or f"Cliente ML #{ml_oid}")[:100]
    payments = ml_order.get('payments') or []
    approved_pay = next((p for p in payments if str(p.get('status') or '').lower() == 'approved'), None)
    is_paid = approved_pay is not None
    pay_id = str(approved_pay.get('id') or '') if approved_pay else ''

    items_out = []
    subtotal = 0.0
    total_cost = 0.0
    ml_fee = 0.0
    for oi in (ml_order.get('order_items') or []):
        item_info = oi.get('item') or {}
        qty = max(1, int(oi.get('quantity') or 1))
        up = float(oi.get('unit_price') or 0)
        ml_fee += float(oi.get('sale_fee') or 0) * qty
        ml_item_id = str(item_info.get('id') or '')
        linked = conn.execute('SELECT product_id FROM ml_listings WHERE user_id = ? AND ml_item_id = ?', (user_id, ml_item_id)).fetchone()
        pid = linked['product_id'] if linked and linked['product_id'] else ''
        ucost = 0.0
        if pid:
            pr = conn.execute('SELECT cost_price FROM products WHERE id = ? AND user_id = ?', (pid, user_id)).fetchone()
            if pr:
                ucost = float(pr['cost_price'] or 0)
            conn.execute('UPDATE products SET stock = CASE WHEN stock >= ? THEN stock - ? ELSE 0 END WHERE id = ? AND user_id = ?', (qty, qty, pid, user_id))
        sub = round(up * qty, 2)
        subtotal += sub
        total_cost += ucost * qty
        items_out.append({
            'productId': pid,
            'productName': str(item_info.get('title') or 'Artículo ML')[:140],
            'unitPrice': up,
            'unitCost': ucost,
            'quantity': qty,
            'subtotal': sub,
            'costSubtotal': round(ucost * qty, 2),
        })

    total_amt = float(ml_order.get('total_amount') or subtotal)
    net_profit = round(subtotal - total_cost - ml_fee, 2)
    folio_str = next_folio_fn(conn, user_id)
    oid = 'ord_' + secrets.token_hex(6)
    tcode = 'ML-' + secrets.token_hex(5).upper()
    now_iso = utc_now().isoformat()
    ship_info = ml_order.get('shipping') or {}
    ship_id = str(ship_info.get('id') or '')
    tl_json = append_tl_fn('[]', 'created', 'Venta importada desde Mercado Libre', f"Orden ML #{ml_oid} · Estado pago: {'Acreditado' if is_paid else 'Pendiente'}")

    conn.execute(
        '''INSERT INTO orders (
               id, user_id, tracking_code, folio_number, customer_name, customer_phone, customer_address,
               items_json, subtotal, discount_amount, discount_label, shipping_cost, tax_amount,
               total, total_cost, net_profit, payment_status, payment_method, mp_payment_id,
               delivery_method, dispatch_status, shipping_carrier, shipping_tracking, timeline_json,
               notes, source, external_channel, external_order_id, created_at
           ) VALUES (?, ?, ?, ?, ?, '', 'Mercado Envíos', ?, ?, 0, '', 0, 0, ?, ?, ?, ?, 'mercadolibre', ?, 'delivery', 'to_prepare', 'Mercado Envíos', ?, ?, ?, 'mercadolibre', 'mercadolibre', ?, ?)''',
        (
            oid, user_id, tcode, folio_str, buyer_name,
            json.dumps(items_out, ensure_ascii=False),
            subtotal, total_amt, total_cost, net_profit,
            'paid' if is_paid else 'pending', pay_id, ship_id, tl_json,
            f"Orden ML #{ml_oid} · Comisión ML: ${ml_fee:,.2f}", ml_oid, now_iso
        )
    )
    conn.execute(
        '''INSERT INTO ml_order_links (id, user_id, ml_order_id, order_id, ml_status, ml_payment_status, ml_shipping_id, ml_total, ml_fee, raw_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
        (
            'mll_' + secrets.token_hex(6), user_id, ml_oid, oid,
            str(ml_order.get('status') or ''), 'approved' if is_paid else 'pending',
            ship_id, total_amt, round(ml_fee, 2), json.dumps(ml_order, ensure_ascii=False)[:4000], now_iso
        )
    )
    conn.commit()
    return {'ok': True, 'duplicate': False, 'order_id': oid, 'folio_number': folio_str, 'tracking_code': tcode}
