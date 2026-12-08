"""
VentaFlow POS v20 — Versioned Database Migrations (SQLite & PostgreSQL compatible).
Creates all v20 ecosystem tables idempotently without modifying existing v19 data.
"""
from datetime import datetime, timezone


V20_TABLES_SQL = [
    """CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        description TEXT NOT NULL,
        applied_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        user_id INTEGER,
        actor_email TEXT DEFAULT '',
        actor_role TEXT DEFAULT '',
        action TEXT NOT NULL,
        resource_type TEXT DEFAULT '',
        resource_id TEXT DEFAULT '',
        details_json TEXT DEFAULT '{}',
        ip TEXT DEFAULT '',
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS webhook_events (
        event_key TEXT PRIMARY KEY,
        provider TEXT NOT NULL,
        status TEXT DEFAULT 'processed',
        payload_summary TEXT DEFAULT '',
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS security_rate_limits (
        rate_key TEXT PRIMARY KEY,
        count INTEGER DEFAULT 0,
        window_start TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS integration_configs (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        provider TEXT NOT NULL,
        environment TEXT DEFAULT 'homologacion',
        status TEXT DEFAULT 'disconnected',
        config_json TEXT DEFAULT '{}',
        secrets_encrypted TEXT DEFAULT '',
        last_verified_at TEXT DEFAULT '',
        last_sync_at TEXT DEFAULT '',
        last_error TEXT DEFAULT '',
        updated_at TEXT NOT NULL,
        UNIQUE(user_id, provider)
    )""",
    """CREATE TABLE IF NOT EXISTS integration_events (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        provider TEXT NOT NULL,
        level TEXT DEFAULT 'info',
        event_type TEXT NOT NULL,
        message TEXT NOT NULL,
        details_json TEXT DEFAULT '{}',
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS integration_jobs (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        provider TEXT NOT NULL,
        job_type TEXT NOT NULL,
        idempotency_key TEXT DEFAULT '',
        payload_json TEXT DEFAULT '{}',
        status TEXT DEFAULT 'pending',
        attempts INTEGER DEFAULT 0,
        max_attempts INTEGER DEFAULT 5,
        next_retry_at TEXT DEFAULT '',
        last_error TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS fiscal_invoices (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        order_id TEXT DEFAULT '',
        environment TEXT DEFAULT 'homologacion',
        cuit_emisor TEXT NOT NULL,
        pto_vta INTEGER NOT NULL,
        cbte_tipo INTEGER NOT NULL,
        cbte_nro INTEGER DEFAULT 0,
        concepto INTEGER DEFAULT 1,
        doc_tipo INTEGER DEFAULT 99,
        doc_nro TEXT DEFAULT '0',
        receptor_nombre TEXT DEFAULT 'Consumidor Final',
        condicion_iva_receptor TEXT DEFAULT 'Consumidor Final',
        imp_total REAL DEFAULT 0,
        imp_neto REAL DEFAULT 0,
        imp_iva REAL DEFAULT 0,
        moneda_id TEXT DEFAULT 'PES',
        cae TEXT DEFAULT '',
        cae_vto TEXT DEFAULT '',
        status TEXT DEFAULT 'pending',
        qr_url TEXT DEFAULT '',
        arca_response_json TEXT DEFAULT '{}',
        idempotency_key TEXT UNIQUE,
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS ml_accounts (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        ml_user_id TEXT DEFAULT '',
        nickname TEXT DEFAULT '',
        site_id TEXT DEFAULT 'MLA',
        access_token_enc TEXT DEFAULT '',
        refresh_token_enc TEXT DEFAULT '',
        token_expires_at TEXT DEFAULT '',
        scopes TEXT DEFAULT '',
        safety_stock INTEGER DEFAULT 0,
        auto_sync_stock INTEGER DEFAULT 1,
        status TEXT DEFAULT 'disconnected',
        last_sync_at TEXT DEFAULT '',
        last_error TEXT DEFAULT '',
        updated_at TEXT NOT NULL,
        UNIQUE(user_id, site_id)
    )""",
    """CREATE TABLE IF NOT EXISTS ml_listings (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        ml_item_id TEXT NOT NULL,
        product_id TEXT DEFAULT '',
        sku TEXT DEFAULT '',
        title TEXT NOT NULL,
        price REAL DEFAULT 0,
        available_quantity INTEGER DEFAULT 0,
        status TEXT DEFAULT 'active',
        permalink TEXT DEFAULT '',
        category_id TEXT DEFAULT '',
        thumbnail TEXT DEFAULT '',
        sync_error TEXT DEFAULT '',
        last_synced_at TEXT DEFAULT '',
        UNIQUE(user_id, ml_item_id)
    )""",
    """CREATE TABLE IF NOT EXISTS ml_order_links (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        ml_order_id TEXT NOT NULL,
        order_id TEXT DEFAULT '',
        ml_status TEXT DEFAULT '',
        ml_payment_status TEXT DEFAULT '',
        ml_shipping_id TEXT DEFAULT '',
        ml_total REAL DEFAULT 0,
        ml_fee REAL DEFAULT 0,
        raw_json TEXT DEFAULT '{}',
        created_at TEXT NOT NULL,
        UNIQUE(user_id, ml_order_id)
    )""",
    """CREATE TABLE IF NOT EXISTS suppliers (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        contact_name TEXT DEFAULT '',
        phone TEXT DEFAULT '',
        email TEXT DEFAULT '',
        cuit TEXT DEFAULT '',
        lead_time_days INTEGER DEFAULT 5,
        rating INTEGER DEFAULT 5,
        notes TEXT DEFAULT '',
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS purchase_orders (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        supplier_id TEXT DEFAULT '',
        supplier_name TEXT DEFAULT '',
        status TEXT DEFAULT 'draft',
        items_json TEXT DEFAULT '[]',
        total_cost REAL DEFAULT 0,
        notes TEXT DEFAULT '',
        received_at TEXT DEFAULT '',
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS intelligence_actions (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        action_type TEXT NOT NULL,
        title TEXT NOT NULL,
        evidence_json TEXT DEFAULT '{}',
        status TEXT DEFAULT 'suggested',
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS store_builder_configs (
        user_id INTEGER PRIMARY KEY,
        template_id TEXT DEFAULT 'belleza_pro',
        draft_json TEXT DEFAULT '{}',
        published_json TEXT DEFAULT '{}',
        versions_json TEXT DEFAULT '[]',
        updated_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS cash_shifts (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        status TEXT DEFAULT 'open',
        opening_cash REAL DEFAULT 0,
        closing_cash REAL DEFAULT 0,
        sales_cash REAL DEFAULT 0,
        sales_transfer REAL DEFAULT 0,
        sales_mp REAL DEFAULT 0,
        sales_ml REAL DEFAULT 0,
        expenses_total REAL DEFAULT 0,
        notes TEXT DEFAULT '',
        opened_at TEXT NOT NULL,
        closed_at TEXT DEFAULT ''
    )""",
]

V20_ALTERS_SQL = [
    "ALTER TABLE store_profiles ADD COLUMN mp_webhook_secret TEXT DEFAULT ''",
    "ALTER TABLE store_profiles ADD COLUMN pkg_height_cm INTEGER DEFAULT 10",
    "ALTER TABLE store_profiles ADD COLUMN pkg_width_cm INTEGER DEFAULT 15",
    "ALTER TABLE store_profiles ADD COLUMN pkg_length_cm INTEGER DEFAULT 20",
    "ALTER TABLE orders ADD COLUMN branch_agency_code TEXT DEFAULT ''",
    "ALTER TABLE orders ADD COLUMN correo_label_pdf_b64 TEXT DEFAULT ''",
    "ALTER TABLE orders ADD COLUMN fiscal_invoice_id TEXT DEFAULT ''",
    "ALTER TABLE orders ADD COLUMN external_channel TEXT DEFAULT ''",
    "ALTER TABLE orders ADD COLUMN external_order_id TEXT DEFAULT ''",
    "ALTER TABLE products ADD COLUMN supplier_id TEXT DEFAULT ''",
]

V20_INDEXES_SQL = [
    "CREATE INDEX IF NOT EXISTS idx_audit_user_created ON audit_logs (user_id, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_int_events_user ON integration_events (user_id, provider, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_int_jobs_status ON integration_jobs (user_id, status, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_fiscal_user_order ON fiscal_invoices (user_id, order_id)",
    "CREATE INDEX IF NOT EXISTS idx_ml_listings_user ON ml_listings (user_id, product_id)",
    "CREATE INDEX IF NOT EXISTS idx_suppliers_user ON suppliers (user_id)",
    "CREATE INDEX IF NOT EXISTS idx_po_user_created ON purchase_orders (user_id, created_at DESC)",
]


def run_v20_migrations(conn, is_postgres: bool = False):
    c = conn.cursor()
    for sql in V20_TABLES_SQL:
        try:
            c.execute(sql)
            conn.commit()
        except Exception:
            if is_postgres:
                conn.rollback()
    for sql in V20_ALTERS_SQL:
        try:
            c.execute(sql)
            conn.commit()
        except Exception:
            if is_postgres:
                conn.rollback()
    for sql in V20_INDEXES_SQL:
        try:
            c.execute(sql)
            conn.commit()
        except Exception:
            if is_postgres:
                conn.rollback()
    try:
        now_iso = datetime.now(timezone.utc).isoformat()
        c.execute(
            '''INSERT INTO schema_migrations (version, description, applied_at)
               VALUES ('v20.0.0', 'Ecosystem tables: security, integrations, ARCA, ML, suppliers, intelligence & store builder', ?)
               ON CONFLICT(version) DO NOTHING''',
            (now_iso,)
        )
        conn.commit()
    except Exception:
        if is_postgres:
            conn.rollback()
