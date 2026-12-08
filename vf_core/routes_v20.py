"""
VentaFlow POS v20 — Modular API Router for Ecosystem v20 endpoints.
Handles Centro de Integraciones, ARCA (WSAA/WSFEv1), Mercado Libre,
Correo Argentino PDF labels, Suppliers/Purchase Orders, VentaFlow Intelligence,
Store Builder (templates/blocks/versions) & Audit Logs.
"""
import base64
import json
import secrets
from datetime import datetime, timezone

from vf_core.security import record_audit_log, claim_webhook_event_idempotent
from vf_core.store_builder import STORE_TEMPLATES, get_or_init_builder_config, save_builder_draft
from vf_integrations.arca import (
    CBTE_TIPOS,
    validate_pem_pair,
    wsaa_login,
    wsfe_get_last_voucher,
    wsfe_get_sales_points,
    wsfe_request_cae,
    build_arca_qr_url,
    re_digits,
)
from vf_integrations.mercadolibre import (
    build_ml_oauth_url,
    exchange_ml_oauth_code,
    ml_api_request,
    import_ml_order_idempotent,
)
from vf_intelligence.engine import build_intelligence_report, answer_assistant_query


def utc_now():
    return datetime.now(timezone.utc)


def log_integration_event(conn, user_id: int, provider: str, level: str, event_type: str, message: str, details=None):
    try:
        conn.execute(
            '''INSERT INTO integration_events (id, user_id, provider, level, event_type, message, details_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
            (
                'iev_' + secrets.token_hex(6), user_id, str(provider)[:32], str(level)[:16],
                str(event_type)[:64], str(message)[:240], json.dumps(details or {}, ensure_ascii=False)[:1500],
                utc_now().isoformat()
            )
        )
    except Exception:
        pass


def handle_v20_get(handler, path: str, parsed, ctx: dict) -> bool:
    """Returns True if route was handled, False to fall through to server.py."""
    get_db = ctx['get_db']
    decrypt_secret = ctx['decrypt_secret']

    if path.startswith('/api/orders/') and path.endswith('/correo-label'):
        oid = path.split('/')[3]
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn)
            if not user:
                return True
            row = conn.execute('SELECT folio_number, correo_label_pdf_b64 FROM orders WHERE id = ? AND user_id = ?', (oid, user['id'])).fetchone()
            if not row or not (row['correo_label_pdf_b64'] or '').strip():
                handler.send_json(404, {'error': 'Este pedido aún no tiene una etiqueta PDF oficial almacenada de Correo Argentino.'})
                return True
            raw_pdf = base64.b64decode(row['correo_label_pdf_b64'])
            handler.send_response(200)
            handler.send_security_headers()
            handler.send_header('Content-Type', 'application/pdf')
            handler.send_header('Content-Disposition', f"inline; filename=\"etiqueta_{row['folio_number'].lstrip('#')}.pdf\"")
            handler.send_header('Content-Length', str(len(raw_pdf)))
            handler.end_headers()
            handler.wfile.write(raw_pdf)
        finally:
            conn.close()
        return True

    if path == '/api/v20/integrations/hub':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            prof = conn.execute('SELECT * FROM store_profiles WHERE user_id = ?', (user['id'],)).fetchone()
            mp_tok = decrypt_secret(prof['mp_access_token'], conn) if prof else ''
            ca_user = (prof['ca_api_user'] or '').strip() if prof else ''
            ca_pass = decrypt_secret(prof['ca_api_pass'], conn) if prof else ''

            arca_row = conn.execute("SELECT * FROM integration_configs WHERE user_id = ? AND provider = 'arca'", (user['id'],)).fetchone()
            arca_cfg = json.loads(arca_row['config_json'] or '{}') if arca_row else {}
            ml_acct = conn.execute('SELECT * FROM ml_accounts WHERE user_id = ? LIMIT 1', (user['id'],)).fetchone()
            events = [dict(r) for r in conn.execute(
                'SELECT * FROM integration_events WHERE user_id = ? ORDER BY created_at DESC LIMIT 30', (user['id'],)
            ).fetchall()]
            jobs = [dict(r) for r in conn.execute(
                'SELECT * FROM integration_jobs WHERE user_id = ? ORDER BY created_at DESC LIMIT 20', (user['id'],)
            ).fetchall()]

            providers = [
                {
                    'provider': 'mercadopago',
                    'name': 'Mercado Pago',
                    'category': 'Pagos y Cobros',
                    'status': 'connected' if mp_tok else 'disconnected',
                    'environment': 'produccion' if mp_tok.startswith('APP_USR-') else ('homologacion' if mp_tok else 'sin_configurar'),
                    'capabilities': ['Links de pago por pedido y envío', 'Verificación real API', 'Webhook idempotente + firma HMAC', 'Control de reversión'],
                    'limitations': ['No acredita pagos sin status=approved y moneda exacta'],
                    'last_error': '',
                },
                {
                    'provider': 'correo_argentino',
                    'name': 'Correo Argentino (MiCorreo)',
                    'category': 'Logística y Envíos',
                    'status': 'connected' if (ca_user and ca_pass) else 'partial',
                    'environment': 'produccion' if (ca_user and ca_pass) else 'sucursales_publicas',
                    'capabilities': ['Buscador oficial de sucursales en vivo', 'Cotización real por CP/peso', 'Alta MiCorreo con peso real', 'Almacenamiento de guía y PDF oficial'],
                    'limitations': ['Requiere usuario, clave y acuerdo MiCorreo para alta automática y etiqueta PDF'],
                    'last_error': '',
                },
                {
                    'provider': 'arca',
                    'name': 'ARCA (AFIP Facturación Electrónica)',
                    'category': 'Facturación Fiscal',
                    'status': arca_row['status'] if arca_row else 'disconnected',
                    'environment': arca_row['environment'] if arca_row else 'homologacion',
                    'config': {
                        'cuit': arca_cfg.get('cuit', ''),
                        'pto_vta': arca_cfg.get('pto_vta', 1),
                        'condicion_fiscal': arca_cfg.get('condicion_fiscal', 'Monotributo'),
                        'default_cbte_tipo': arca_cfg.get('default_cbte_tipo', 11),
                        'has_cert': bool(arca_row and arca_row['secrets_encrypted']),
                        'cert_expires_at': arca_cfg.get('cert_expires_at', ''),
                    },
                    'capabilities': ['Autenticación oficial WSAA (CMS/PKCS#7)', 'Emisión WSFEv1 (Factura A/B/C, NC/ND)', 'Almacenamiento seguro de CAE + QR oficial', 'Idempotencia anti-duplicados'],
                    'limitations': ['Requiere certificado digital (.crt) y clave privada (.key) autorizados en ARCA para WSFEv1'],
                    'last_verified_at': arca_row['last_verified_at'] if arca_row else '',
                    'last_error': arca_row['last_error'] if arca_row else '',
                },
                {
                    'provider': 'mercadolibre',
                    'name': 'Mercado Libre',
                    'category': 'Marketplace',
                    'status': ml_acct['status'] if ml_acct else 'disconnected',
                    'environment': 'produccion',
                    'config': {
                        'nickname': ml_acct['nickname'] if ml_acct else '',
                        'ml_user_id': ml_acct['ml_user_id'] if ml_acct else '',
                        'safety_stock': int(ml_acct['safety_stock'] or 0) if ml_acct else 0,
                        'auto_sync_stock': bool(ml_acct['auto_sync_stock']) if ml_acct else True,
                    },
                    'capabilities': ['Vinculación OAuth 2.0 oficial', 'Sincronización de stock con margen de seguridad', 'Importación idempotente de ventas ML', 'Webhooks oficiales'],
                    'limitations': ['Requiere ML_CLIENT_ID y ML_CLIENT_SECRET configurados en la plataforma'],
                    'last_sync_at': ml_acct['last_sync_at'] if ml_acct else '',
                    'last_error': ml_acct['last_error'] if ml_acct else '',
                },
            ]
            handler.send_json(200, {'providers': providers, 'events': events, 'jobs': jobs})
        finally:
            conn.close()
        return True

    if path == '/api/v20/arca/invoices':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            rows = [dict(r) for r in conn.execute(
                'SELECT * FROM fiscal_invoices WHERE user_id = ? ORDER BY created_at DESC LIMIT 100', (user['id'],)
            ).fetchall()]
            handler.send_json(200, {'invoices': rows, 'cbte_tipos': CBTE_TIPOS})
        finally:
            conn.close()
        return True

    if path == '/api/v20/ml/status':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            acct = conn.execute('SELECT id, ml_user_id, nickname, site_id, safety_stock, auto_sync_stock, status, last_sync_at, last_error FROM ml_accounts WHERE user_id = ? LIMIT 1', (user['id'],)).fetchone()
            listings = [dict(r) for r in conn.execute('SELECT * FROM ml_listings WHERE user_id = ? ORDER BY last_synced_at DESC LIMIT 100', (user['id'],)).fetchall()]
            orders = [dict(r) for r in conn.execute('SELECT * FROM ml_order_links WHERE user_id = ? ORDER BY created_at DESC LIMIT 50', (user['id'],)).fetchall()]
            cfg = ctx['load_config'](conn)
            ml_cid = (cfg.get('ML_CLIENT_ID') or '').strip()
            base_url = handler.get_base_url(conn)
            oauth_url = build_ml_oauth_url(ml_cid, f"{base_url}/api/v20/ml/oauth-callback", f"u_{user['id']}") if ml_cid else ''
            handler.send_json(200, {
                'account': dict(acct) if acct else None,
                'listings': listings,
                'orders': orders,
                'oauth_ready': bool(ml_cid),
                'oauth_url': oauth_url,
            })
        finally:
            conn.close()
        return True

    if path == '/api/v20/suppliers':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            rows = [dict(r) for r in conn.execute('SELECT * FROM suppliers WHERE user_id = ? ORDER BY name ASC', (user['id'],)).fetchall()]
            handler.send_json(200, {'suppliers': rows})
        finally:
            conn.close()
        return True

    if path == '/api/v20/purchase-orders':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            rows = [dict(r) for r in conn.execute('SELECT * FROM purchase_orders WHERE user_id = ? ORDER BY created_at DESC LIMIT 100', (user['id'],)).fetchall()]
            handler.send_json(200, {'purchase_orders': rows})
        finally:
            conn.close()
        return True

    if path == '/api/v20/intelligence/report':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            report = build_intelligence_report(conn, user['id'])
            handler.send_json(200, report)
        finally:
            conn.close()
        return True

    if path == '/api/v20/store-builder':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            cfg = get_or_init_builder_config(conn, user['id'])
            handler.send_json(200, {'templates': STORE_TEMPLATES, 'builder': cfg})
        finally:
            conn.close()
        return True

    if path == '/api/v20/ml/oauth-callback':
        from urllib.parse import parse_qs
        q = parse_qs(parsed.query)
        code = (q.get('code') or [''])[0].strip()
        state_val = (q.get('state') or [''])[0].strip()
        if not code or not state_val.startswith('u_'):
            handler.send_json(400, {'error': 'Parámetros OAuth de Mercado Libre inválidos.'})
            return True
        try:
            uid = int(state_val[2:])
        except Exception:
            handler.send_json(400, {'error': 'Estado OAuth inválido.'})
            return True
        conn = get_db()
        try:
            cfg = ctx['load_config'](conn)
            ml_cid = (cfg.get('ML_CLIENT_ID') or '').strip()
            ml_csec = (cfg.get('ML_CLIENT_SECRET') or '').strip()
            if not (ml_cid and ml_csec):
                handler.send_json(400, {'error': 'ML_CLIENT_ID / ML_CLIENT_SECRET no configurados en el servidor.'})
                return True
            base_url = handler.get_base_url(conn)
            tok_data = exchange_ml_oauth_code(ml_cid, ml_csec, code, f"{base_url}/api/v20/ml/oauth-callback")
            acc_tok = str(tok_data.get('access_token') or '').strip()
            ref_tok = str(tok_data.get('refresh_token') or '').strip()
            ml_uid = str(tok_data.get('user_id') or '').strip()
            if not acc_tok:
                handler.send_json(400, {'error': 'Mercado Libre no devolvió access_token válido.'})
                return True
            nickname = ''
            try:
                _, me = ml_api_request('GET', '/users/me', access_token=acc_tok)
                nickname = str(me.get('nickname') or '')[:80]
            except Exception:
                pass
            now_iso = utc_now().isoformat()
            conn.execute(
                '''INSERT INTO ml_accounts (id, user_id, ml_user_id, nickname, site_id, access_token_enc, refresh_token_enc, status, last_sync_at, last_error, updated_at)
                   VALUES (?, ?, ?, ?, 'MLA', ?, ?, 'connected', ?, '', ?)
                   ON CONFLICT(user_id, site_id) DO UPDATE SET ml_user_id = excluded.ml_user_id, nickname = excluded.nickname,
                   access_token_enc = excluded.access_token_enc, refresh_token_enc = excluded.refresh_token_enc,
                   status = 'connected', last_sync_at = excluded.last_sync_at, last_error = '', updated_at = excluded.updated_at''',
                ('mla_' + secrets.token_hex(6), uid, ml_uid, nickname, ctx['encrypt_secret'](acc_tok, conn), ctx['encrypt_secret'](ref_tok, conn), now_iso, now_iso)
            )
            log_integration_event(conn, uid, 'mercadolibre', 'info', 'oauth_connected', f"Cuenta ML vinculada por OAuth: {nickname or ml_uid}")
            conn.commit()
            handler.send_response(302)
            handler.send_security_headers()
            handler.send_header('Location', '/?tab=integrations&ml=connected')
            handler.end_headers()
        except Exception as e:
            handler.send_json(502, {'error': f"Error vinculando Mercado Libre: {e}"})
        finally:
            conn.close()
        return True

    if path == '/api/v20/cash-shifts':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            rows = [dict(r) for r in conn.execute('SELECT * FROM cash_shifts WHERE user_id = ? ORDER BY opened_at DESC LIMIT 30', (user['id'],)).fetchall()]
            open_shift = next((r for r in rows if r['status'] == 'open'), None)
            handler.send_json(200, {'open_shift': open_shift, 'shifts': rows})
        finally:
            conn.close()
        return True

    if path == '/api/v20/audit-logs':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            rows = [dict(r) for r in conn.execute('SELECT * FROM audit_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 100', (user['id'],)).fetchall()]
            handler.send_json(200, {'logs': rows})
        finally:
            conn.close()
        return True

    return False


def handle_v20_post(handler, path: str, body: dict, ip: str, ctx: dict) -> bool:
    get_db = ctx['get_db']
    encrypt_secret = ctx['encrypt_secret']
    decrypt_secret = ctx['decrypt_secret']

    if path == '/api/v20/arca/config':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            cuit = re_digits(body.get('cuit') or '')
            if len(cuit) != 11:
                handler.send_json(400, {'error': 'Ingresá un CUIT válido de 11 dígitos sin guiones.'})
                return True
            env = 'produccion' if str(body.get('environment') or '').lower() == 'produccion' else 'homologacion'
            pto_vta = max(1, min(99999, int(body.get('pto_vta') or 1)))
            cond_fiscal = str(body.get('condicion_fiscal') or 'Monotributo').strip()[:60]
            def_cbte = int(body.get('default_cbte_tipo') or (11 if 'monotrib' in cond_fiscal.lower() else 6))
            if def_cbte not in CBTE_TIPOS:
                def_cbte = 11

            cert_pem = str(body.get('cert_pem') or '').strip()
            key_pem = str(body.get('key_pem') or '').strip()
            existing = conn.execute("SELECT * FROM integration_configs WHERE user_id = ? AND provider = 'arca'", (user['id'],)).fetchone()
            ex_cfg = json.loads(existing['config_json'] or '{}') if existing else {}
            secrets_enc = existing['secrets_encrypted'] if existing else ''
            cert_exp = ex_cfg.get('cert_expires_at', '')

            if cert_pem or key_pem:
                if not (cert_pem and key_pem):
                    handler.send_json(400, {'error': 'Debés cargar tanto el certificado (.crt PEM) como la clave privada (.key PEM).'})
                    return True
                try:
                    pinfo = validate_pem_pair(cert_pem, key_pem)
                    if pinfo['expired']:
                        handler.send_json(400, {'error': f"El certificado digital está vencido ({pinfo['expires_at'][:10]})."})
                        return True
                    cert_exp = pinfo['expires_at']
                except Exception as e:
                    handler.send_json(400, {'error': f"Certificado o clave privada PEM inválidos: {e}"})
                    return True
                secrets_enc = encrypt_secret(json.dumps({'cert_pem': cert_pem, 'key_pem': key_pem}), conn)

            cfg_obj = {'cuit': cuit, 'pto_vta': pto_vta, 'condicion_fiscal': cond_fiscal, 'default_cbte_tipo': def_cbte, 'cert_expires_at': cert_exp}
            now_iso = utc_now().isoformat()
            new_status = 'configured_unverified' if secrets_enc else 'incomplete'
            conn.execute(
                '''INSERT INTO integration_configs (id, user_id, provider, environment, status, config_json, secrets_encrypted, last_error, updated_at)
                   VALUES (?, ?, 'arca', ?, ?, ?, ?, '', ?)
                   ON CONFLICT(user_id, provider) DO UPDATE SET environment = excluded.environment, status = excluded.status,
                   config_json = excluded.config_json, secrets_encrypted = excluded.secrets_encrypted, last_error = '', updated_at = excluded.updated_at''',
                ('int_' + secrets.token_hex(6), user['id'], env, new_status, json.dumps(cfg_obj, ensure_ascii=False), secrets_enc, now_iso)
            )
            log_integration_event(conn, user['id'], 'arca', 'info', 'config_saved', f"ARCA configurado ({env}, CUIT {cuit}, PV {pto_vta})")
            record_audit_log(conn, user['id'], user['email'], 'owner', 'arca_config_saved', 'integration', 'arca', {'env': env, 'cuit': cuit, 'pto_vta': pto_vta}, ip)
            conn.commit()
            handler.send_json(200, {'ok': True, 'status': new_status, 'config': cfg_obj})
        finally:
            conn.close()
        return True

    if path == '/api/v20/arca/issue':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            order_id = str(body.get('order_id') or '').strip()
            cbte_tipo = int(body.get('cbte_tipo') or 11)
            if cbte_tipo not in CBTE_TIPOS:
                handler.send_json(400, {'error': 'Tipo de comprobante ARCA inválido.'})
                return True
            arca_row = conn.execute("SELECT * FROM integration_configs WHERE user_id = ? AND provider = 'arca'", (user['id'],)).fetchone()
            if not arca_row or not arca_row['secrets_encrypted']:
                handler.send_json(400, {'error': 'Primero configurá tu CUIT y certificado digital oficial en Centro de Integraciones → ARCA.'})
                return True
            cfg = json.loads(arca_row['config_json'] or '{}')
            cuit = cfg.get('cuit', '')
            pto_vta = int(body.get('pto_vta') or cfg.get('pto_vta') or 1)
            env = arca_row['environment'] or 'homologacion'

            idem_key = f"arca:{user['id']}:{order_id or secrets.token_hex(6)}:{cbte_tipo}"
            if order_id:
                existing_inv = conn.execute('SELECT * FROM fiscal_invoices WHERE idempotency_key = ?', (idem_key,)).fetchone()
                if existing_inv and existing_inv['status'] == 'authorized':
                    handler.send_json(200, {'ok': True, 'duplicate': True, 'invoice': dict(existing_inv)})
                    return True

            imp_total = round(float(body.get('imp_total') or 0), 2)
            receptor_nombre = str(body.get('receptor_nombre') or 'Consumidor Final').strip()[:100]
            if order_id:
                ord_row = conn.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (order_id, user['id'])).fetchone()
                if not ord_row:
                    handler.send_json(404, {'error': 'Pedido no encontrado.'})
                    return True
                if ord_row['payment_status'] != 'paid' and not body.get('allow_unpaid'):
                    handler.send_json(400, {'error': 'Por seguridad fiscal, verificá que el pedido esté abonado antes de emitir comprobante ARCA.'})
                    return True
                if imp_total <= 0:
                    imp_total = round(float(ord_row['total'] or 0), 2)
                receptor_nombre = ord_row['customer_name'] or receptor_nombre

            if imp_total <= 0:
                handler.send_json(400, {'error': 'El importe total del comprobante debe ser mayor a 0.'})
                return True

            doc_tipo = int(body.get('doc_tipo') or 99)
            doc_nro = re_digits(body.get('doc_nro') or '0') or '0'
            concepto = int(body.get('concepto') or 1)
            if cbte_tipo in (1, 2, 3, 6, 7, 8):
                imp_neto = round(imp_total / 1.21, 2)
                imp_iva = round(imp_total - imp_neto, 2)
            else:
                imp_neto = imp_total
                imp_iva = 0.0

            sec = json.loads(decrypt_secret(arca_row['secrets_encrypted'], conn) or '{}')
            try:
                ta = wsaa_login(env, sec['cert_pem'], sec['key_pem'], service='wsfe')
                last_nro = wsfe_get_last_voucher(env, ta['token'], ta['sign'], cuit, pto_vta, cbte_tipo)
                next_nro = last_nro + 1
                res_cae = wsfe_request_cae(env, ta['token'], ta['sign'], cuit, pto_vta, cbte_tipo, next_nro, concepto, doc_tipo, doc_nro, imp_total, imp_neto, imp_iva)
            except Exception as e:
                err_s = str(e)[:220]
                log_integration_event(conn, user['id'], 'arca', 'error', 'invoice_error', f"Error WSAA/WSFEv1: {err_s}", {'order_id': order_id})
                conn.execute("UPDATE integration_configs SET last_error = ?, updated_at = ? WHERE user_id = ? AND provider = 'arca'", (err_s, utc_now().isoformat(), user['id']))
                conn.commit()
                handler.send_json(502, {'error': f"Error comunicando con ARCA ({env}): {err_s}"})
                return True

            inv_id = 'inv_' + secrets.token_hex(6)
            now_iso = utc_now().isoformat()
            qr_url = build_arca_qr_url(cuit, pto_vta, cbte_tipo, next_nro, imp_total, doc_tipo, doc_nro, res_cae['cae'], now_iso) if res_cae['approved'] else ''
            inv_status = 'authorized' if res_cae['approved'] else 'rejected'
            conn.execute(
                '''INSERT INTO fiscal_invoices (
                       id, user_id, order_id, environment, cuit_emisor, pto_vta, cbte_tipo, cbte_nro,
                       concepto, doc_tipo, doc_nro, receptor_nombre, condicion_iva_receptor,
                       imp_total, imp_neto, imp_iva, moneda_id, cae, cae_vto, status, qr_url, arca_response_json, idempotency_key, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PES', ?, ?, ?, ?, ?, ?, ?)''',
                (
                    inv_id, user['id'], order_id, env, cuit, pto_vta, cbte_tipo, next_nro,
                    concepto, doc_tipo, doc_nro, receptor_nombre, str(body.get('condicion_iva_receptor') or 'Consumidor Final')[:60],
                    imp_total, imp_neto, imp_iva, res_cae['cae'], res_cae['cae_vto'], inv_status, qr_url,
                    json.dumps(res_cae, ensure_ascii=False), idem_key, now_iso
                )
            )
            if res_cae['approved'] and order_id:
                conn.execute('UPDATE orders SET fiscal_invoice_id = ? WHERE id = ? AND user_id = ?', (inv_id, order_id, user['id']))
            log_integration_event(conn, user['id'], 'arca', 'info' if res_cae['approved'] else 'error', 'invoice_issued', f"{CBTE_TIPOS[cbte_tipo]} {pto_vta:04d}-{next_nro:08d} ({inv_status})", {'cae': res_cae['cae']})
            record_audit_log(conn, user['id'], user['email'], 'owner', 'arca_invoice_issued', 'fiscal_invoice', inv_id, {'order_id': order_id, 'status': inv_status, 'cae': res_cae['cae']}, ip)
            conn.commit()
            inv_row = conn.execute('SELECT * FROM fiscal_invoices WHERE id = ?', (inv_id,)).fetchone()
            handler.send_json(200 if res_cae['approved'] else 400, {'ok': res_cae['approved'], 'invoice': dict(inv_row)})
        finally:
            conn.close()
        return True

    if path == '/api/v20/integrations/test':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            provider = str(body.get('provider') or '').strip().lower()
            now_iso = utc_now().isoformat()
            if provider == 'arca':
                arca_row = conn.execute("SELECT * FROM integration_configs WHERE user_id = ? AND provider = 'arca'", (user['id'],)).fetchone()
                if not arca_row or not arca_row['secrets_encrypted']:
                    handler.send_json(400, {'ok': False, 'error': 'Cargá primero tu CUIT y certificado digital PEM.'})
                    return True
                cfg = json.loads(arca_row['config_json'] or '{}')
                sec = json.loads(decrypt_secret(arca_row['secrets_encrypted'], conn) or '{}')
                try:
                    ta = wsaa_login(arca_row['environment'] or 'homologacion', sec['cert_pem'], sec['key_pem'], 'wsfe')
                    pts = wsfe_get_sales_points(arca_row['environment'] or 'homologacion', ta['token'], ta['sign'], cfg.get('cuit', ''))
                    conn.execute("UPDATE integration_configs SET status = 'connected', last_verified_at = ?, last_error = '', updated_at = ? WHERE user_id = ? AND provider = 'arca'", (now_iso, now_iso, user['id']))
                    log_integration_event(conn, user['id'], 'arca', 'info', 'connection_verified', f"WSAA + WSFEv1 verificados ({len(pts)} puntos de venta)")
                    conn.commit()
                    handler.send_json(200, {'ok': True, 'status': 'connected', 'sales_points': pts, 'ta_expiration': ta['expiration']})
                except Exception as e:
                    err_s = str(e)[:200]
                    conn.execute("UPDATE integration_configs SET status = 'error', last_error = ?, updated_at = ? WHERE user_id = ? AND provider = 'arca'", (err_s, now_iso, user['id']))
                    log_integration_event(conn, user['id'], 'arca', 'error', 'connection_failed', err_s)
                    conn.commit()
                    handler.send_json(400, {'ok': False, 'error': err_s})
                return True

            if provider == 'mercadolibre':
                acct = conn.execute('SELECT * FROM ml_accounts WHERE user_id = ? LIMIT 1', (user['id'],)).fetchone()
                if not acct or not acct['access_token_enc']:
                    handler.send_json(400, {'ok': False, 'error': 'Todavía no vinculaste tu cuenta de Mercado Libre por OAuth.'})
                    return True
                tok = decrypt_secret(acct['access_token_enc'], conn)
                try:
                    _, me = ml_api_request('GET', '/users/me', access_token=tok)
                    conn.execute("UPDATE ml_accounts SET status = 'connected', nickname = ?, last_sync_at = ?, last_error = '', updated_at = ? WHERE id = ?", (me.get('nickname') or acct['nickname'], now_iso, now_iso, acct['id']))
                    log_integration_event(conn, user['id'], 'mercadolibre', 'info', 'connection_verified', f"Cuenta ML verificada: {me.get('nickname')}")
                    conn.commit()
                    handler.send_json(200, {'ok': True, 'status': 'connected', 'nickname': me.get('nickname')})
                except Exception as e:
                    err_s = str(e)[:200]
                    conn.execute("UPDATE ml_accounts SET status = 'error', last_error = ?, updated_at = ? WHERE id = ?", (err_s, now_iso, acct['id']))
                    conn.commit()
                    handler.send_json(400, {'ok': False, 'error': err_s})
                return True

            handler.send_json(400, {'ok': False, 'error': 'Proveedor no soportado para test directo.'})
        finally:
            conn.close()
        return True

    if path == '/api/v20/ml/config':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            safety = max(0, min(500, int(body.get('safety_stock') or 0)))
            auto_sync = 1 if body.get('auto_sync_stock', True) else 0
            now_iso = utc_now().isoformat()
            conn.execute(
                '''INSERT INTO ml_accounts (id, user_id, site_id, safety_stock, auto_sync_stock, status, updated_at)
                   VALUES (?, ?, 'MLA', ?, ?, 'disconnected', ?)
                   ON CONFLICT(user_id, site_id) DO UPDATE SET safety_stock = excluded.safety_stock, auto_sync_stock = excluded.auto_sync_stock, updated_at = excluded.updated_at''',
                ('mla_' + secrets.token_hex(6), user['id'], safety, auto_sync, now_iso)
            )
            if body.get('link_ml_item_id') and body.get('link_product_id'):
                ml_iid = str(body['link_ml_item_id']).strip().upper()[:32]
                pid = str(body['link_product_id']).strip()[:40]
                pr = conn.execute('SELECT name, price, stock, sku FROM products WHERE id = ? AND user_id = ?', (pid, user['id'])).fetchone()
                if pr:
                    conn.execute(
                        '''INSERT INTO ml_listings (id, user_id, ml_item_id, product_id, sku, title, price, available_quantity, status, last_synced_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
                           ON CONFLICT(user_id, ml_item_id) DO UPDATE SET product_id = excluded.product_id, sku = excluded.sku, last_synced_at = excluded.last_synced_at''',
                        ('mll_' + secrets.token_hex(6), user['id'], ml_iid, pid, pr['sku'] or '', pr['name'], float(pr['price'] or 0), int(pr['stock'] or 0), now_iso)
                    )
            conn.commit()
            handler.send_json(200, {'ok': True})
        finally:
            conn.close()
        return True

    if path == '/api/v20/ml/import-order':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            ml_order = body.get('ml_order') if isinstance(body.get('ml_order'), dict) else {}
            def _next_folio(c, uid):
                p = c.execute('SELECT next_folio_number FROM store_profiles WHERE user_id = ?', (uid,)).fetchone()
                n = int((p['next_folio_number'] if p else 1001) or 1001)
                c.execute('UPDATE store_profiles SET next_folio_number = ? WHERE user_id = ?', (n + 1, uid))
                return '#' + str(n).zfill(6)
            res = import_ml_order_idempotent(conn, user['id'], ml_order, _next_folio, ctx['append_timeline_event'])
            handler.send_json(200 if res.get('ok') else 400, res)
        finally:
            conn.close()
        return True

    if path == '/api/v20/suppliers':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            sname = str(body.get('name') or '').strip()[:100]
            if not sname:
                handler.send_json(400, {'error': 'Ingresá el nombre del proveedor.'})
                return True
            sid = 'sup_' + secrets.token_hex(6)
            conn.execute(
                '''INSERT INTO suppliers (id, user_id, name, contact_name, phone, email, cuit, lead_time_days, rating, notes, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                (
                    sid, user['id'], sname, str(body.get('contact_name') or '').strip()[:80],
                    str(body.get('phone') or '').strip()[:40], str(body.get('email') or '').strip()[:100],
                    re_digits(body.get('cuit') or '')[:11], max(1, min(90, int(body.get('lead_time_days') or 5))),
                    max(1, min(5, int(body.get('rating') or 5))), str(body.get('notes') or '').strip()[:300],
                    utc_now().isoformat()
                )
            )
            conn.commit()
            row = conn.execute('SELECT * FROM suppliers WHERE id = ?', (sid,)).fetchone()
            handler.send_json(201, {'supplier': dict(row)})
        finally:
            conn.close()
        return True

    if path == '/api/v20/purchase-orders':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            items = body.get('items') if isinstance(body.get('items'), list) else []
            if not items:
                handler.send_json(400, {'error': 'Agregá al menos 1 producto a la orden de compra.'})
                return True
            clean_items = []
            tot_cost = 0.0
            for it in items[:50]:
                pid = str(it.get('product_id') or '').strip()
                qty = max(1, int(it.get('qty') or 1))
                ucost = max(0.0, float(it.get('unit_cost') or 0))
                pr = conn.execute('SELECT name FROM products WHERE id = ? AND user_id = ?', (pid, user['id'])).fetchone() if pid else None
                pname = pr['name'] if pr else str(it.get('name') or 'Artículo')[:100]
                tot_cost += round(qty * ucost, 2)
                clean_items.append({'product_id': pid, 'name': pname, 'qty': qty, 'unit_cost': ucost})
            poid = 'po_' + secrets.token_hex(6)
            sup_id = str(body.get('supplier_id') or '').strip()
            sup_name = str(body.get('supplier_name') or '').strip()[:100]
            if sup_id and not sup_name:
                sr = conn.execute('SELECT name FROM suppliers WHERE id = ? AND user_id = ?', (sup_id, user['id'])).fetchone()
                if sr:
                    sup_name = sr['name']
            conn.execute(
                '''INSERT INTO purchase_orders (id, user_id, supplier_id, supplier_name, status, items_json, total_cost, notes, created_at)
                   VALUES (?, ?, ?, ?, 'ordered', ?, ?, ?, ?)''',
                (poid, user['id'], sup_id, sup_name or 'Proveedor Directo', json.dumps(clean_items, ensure_ascii=False), round(tot_cost, 2), str(body.get('notes') or '').strip()[:300], utc_now().isoformat())
            )
            record_audit_log(conn, user['id'], user['email'], 'owner', 'po_created', 'purchase_order', poid, {'total_cost': tot_cost, 'items': len(clean_items)}, ip)
            conn.commit()
            row = conn.execute('SELECT * FROM purchase_orders WHERE id = ?', (poid,)).fetchone()
            handler.send_json(201, {'purchase_order': dict(row)})
        finally:
            conn.close()
        return True

    if path.startswith('/api/v20/purchase-orders/') and path.endswith('/receive'):
        poid = path.split('/')[4]
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            po = conn.execute('SELECT * FROM purchase_orders WHERE id = ? AND user_id = ?', (poid, user['id'])).fetchone()
            if not po:
                handler.send_json(404, {'error': 'Orden de compra no encontrada.'})
                return True
            if po['status'] == 'received':
                handler.send_json(400, {'error': 'Esta orden de compra ya fue recibida.'})
                return True
            items = json.loads(po['items_json'] or '[]')
            for it in items:
                pid = str(it.get('product_id') or '').strip()
                qty = max(1, int(it.get('qty') or 1))
                ucost = max(0.0, float(it.get('unit_cost') or 0))
                if pid:
                    if ucost > 0:
                        conn.execute('UPDATE products SET stock = stock + ?, cost_price = ? WHERE id = ? AND user_id = ?', (qty, ucost, pid, user['id']))
                    else:
                        conn.execute('UPDATE products SET stock = stock + ? WHERE id = ? AND user_id = ?', (qty, pid, user['id']))
            now_iso = utc_now().isoformat()
            conn.execute("UPDATE purchase_orders SET status = 'received', received_at = ? WHERE id = ? AND user_id = ?", (now_iso, poid, user['id']))
            record_audit_log(conn, user['id'], user['email'], 'owner', 'po_received', 'purchase_order', poid, {'items_count': len(items)}, ip)
            conn.commit()
            updated = conn.execute('SELECT * FROM purchase_orders WHERE id = ?', (poid,)).fetchone()
            handler.send_json(200, {'ok': True, 'purchase_order': dict(updated)})
        finally:
            conn.close()
        return True

    if path == '/api/v20/intelligence/ask':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            q = str(body.get('question') or '').strip()[:400]
            if not q:
                handler.send_json(400, {'error': 'Escribí tu consulta sobre tu negocio.'})
                return True
            ans = answer_assistant_query(conn, user['id'], q)
            handler.send_json(200, ans)
        finally:
            conn.close()
        return True

    if path == '/api/v20/cash-shifts/open':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            existing = conn.execute("SELECT id FROM cash_shifts WHERE user_id = ? AND status = 'open'", (user['id'],)).fetchone()
            if existing:
                handler.send_json(400, {'error': 'Ya tenés un turno de caja abierto. Cerralo antes de abrir uno nuevo.'})
                return True
            opening_cash = max(0.0, round(float(body.get('opening_cash') or 0), 2))
            notes = str(body.get('notes') or '').strip()[:240]
            sid = 'csh_' + secrets.token_hex(6)
            now_iso = utc_now().isoformat()
            conn.execute(
                "INSERT INTO cash_shifts (id, user_id, status, opening_cash, notes, opened_at) VALUES (?, ?, 'open', ?, ?, ?)",
                (sid, user['id'], opening_cash, notes, now_iso)
            )
            record_audit_log(conn, user['id'], user['email'], 'owner', 'cash_shift_open', 'cash_shift', sid, {'opening_cash': opening_cash}, ip)
            conn.commit()
            row = conn.execute('SELECT * FROM cash_shifts WHERE id = ?', (sid,)).fetchone()
            handler.send_json(201, {'shift': dict(row)})
        finally:
            conn.close()
        return True

    if path == '/api/v20/cash-shifts/close':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            sh = conn.execute("SELECT * FROM cash_shifts WHERE user_id = ? AND status = 'open' ORDER BY opened_at DESC LIMIT 1", (user['id'],)).fetchone()
            if not sh:
                handler.send_json(400, {'error': 'No hay ningún turno de caja abierto.'})
                return True
            closing_cash = max(0.0, round(float(body.get('closing_cash') or 0), 2))
            notes = str(body.get('notes') or sh['notes'] or '').strip()[:240]
            opened_at = sh['opened_at']
            ords = conn.execute(
                "SELECT total, payment_method, external_channel FROM orders WHERE user_id = ? AND payment_status = 'paid' AND dispatch_status != 'cancelled' AND created_at >= ?",
                (user['id'], opened_at)
            ).fetchall()
            s_cash = round(sum(float(o['total'] or 0) for o in ords if o['payment_method'] == 'cash'), 2)
            s_tr = round(sum(float(o['total'] or 0) for o in ords if o['payment_method'] == 'transfer'), 2)
            s_ml = round(sum(float(o['total'] or 0) for o in ords if (o['external_channel'] or '') == 'mercadolibre'), 2)
            s_mp = round(sum(float(o['total'] or 0) for o in ords if o['payment_method'] in ('mercadopago', 'external_link', '') and (o['external_channel'] or '') != 'mercadolibre'), 2)
            exps = conn.execute('SELECT SUM(amount) AS tot FROM expenses WHERE user_id = ? AND created_at >= ?', (user['id'], opened_at)).fetchone()
            exp_tot = round(float((exps['tot'] if exps else 0) or 0), 2)
            now_iso = utc_now().isoformat()
            conn.execute(
                '''UPDATE cash_shifts
                   SET status = 'closed', closing_cash = ?, sales_cash = ?, sales_transfer = ?, sales_mp = ?, sales_ml = ?,
                       expenses_total = ?, notes = ?, closed_at = ?
                   WHERE id = ? AND user_id = ?''',
                (closing_cash, s_cash, s_tr, s_mp, s_ml, exp_tot, notes, now_iso, sh['id'], user['id'])
            )
            record_audit_log(conn, user['id'], user['email'], 'owner', 'cash_shift_close', 'cash_shift', sh['id'], {'closing_cash': closing_cash, 'sales_cash': s_cash, 'sales_mp': s_mp}, ip)
            conn.commit()
            updated = conn.execute('SELECT * FROM cash_shifts WHERE id = ?', (sh['id'],)).fetchone()
            handler.send_json(200, {'ok': True, 'shift': dict(updated)})
        finally:
            conn.close()
        return True

    if path == '/api/v20/store-builder/save':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            tpl_id = str(body.get('template_id') or 'belleza_pro').strip()
            blocks = body.get('blocks') if isinstance(body.get('blocks'), list) else []
            publish = bool(body.get('publish', False))
            cfg = save_builder_draft(conn, user['id'], tpl_id, blocks, publish=publish)
            record_audit_log(conn, user['id'], user['email'], 'owner', 'store_builder_publish' if publish else 'store_builder_draft', 'store_builder', tpl_id, {}, ip)
            conn.commit()
            handler.send_json(200, {'ok': True, 'builder': cfg})
        finally:
            conn.close()
        return True

    if path == '/api/v20/store-builder/restore':
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            vid = str(body.get('version_id') or '').strip()
            cur = get_or_init_builder_config(conn, user['id'])
            match = next((v for v in (cur.get('versions') or []) if v.get('version_id') == vid), None)
            if not match or not isinstance(match.get('config'), dict):
                handler.send_json(404, {'error': 'Versión de diseño no encontrada.'})
                return True
            cobj = match['config']
            cfg = save_builder_draft(conn, user['id'], cobj.get('template_id', 'belleza_pro'), cobj.get('blocks', []), publish=True)
            handler.send_json(200, {'ok': True, 'builder': cfg})
        finally:
            conn.close()
        return True

    return False


def handle_v20_delete(handler, path: str, ctx: dict) -> bool:
    get_db = ctx['get_db']
    if path.startswith('/api/v20/suppliers/'):
        sid = path.split('/')[-1]
        conn = get_db()
        try:
            user, _ = handler.require_active_user(conn, owner_only=True)
            if not user:
                return True
            conn.execute('DELETE FROM suppliers WHERE id = ? AND user_id = ?', (sid, user['id']))
            conn.commit()
            handler.send_json(200, {'ok': True})
        finally:
            conn.close()
        return True
    return False
