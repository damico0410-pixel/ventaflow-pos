"""
VentaFlow POS v20 — Constructor Visual de Tiendas (Desacoplado 100% de los datos comerciales).
Cambiar de plantilla, editar bloques, guardar borradores o restaurar versiones
JAMÁS altera productos, precios, stock, pedidos, pagos ni envíos.
"""
import json
from datetime import datetime, timezone


STORE_TEMPLATES = [
    {
        'id': 'belleza_pro',
        'name': 'Belleza & Cosmética Editorial',
        'industry': 'Belleza y Cosmética',
        'preview_accent': '#9333EA',
        'hero_bg': 'linear-gradient(135deg, #2E1065 0%, #7E22CE 55%, #DB2777 100%)',
        'card_style': 'rounded-3xl',
        'font_style': 'serif',
        'default_blocks': [
            {'id': 'blk_marquee', 'type': 'marquee', 'enabled': True, 'text': '✨ ENVÍOS A TODO EL PAÍS POR CORREO ARGENTINO · 3 CUOTAS SIN INTERÉS · MAYORISTA AUTOMÁTICO ✨'},
            {'id': 'blk_hero', 'type': 'hero', 'enabled': True, 'badge': 'NUEVA COLECCIÓN', 'title': 'Tu rutina de belleza, en un solo lugar', 'subtitle': 'Elegí tus tonos favoritos, armá tu carrito y seguí tu paquete en vivo.', 'cta': 'Explorar Catálogo'},
            {'id': 'blk_trust', 'type': 'trust_strip', 'enabled': True, 'items': ['💳 Pago Protegido MP', '🚚 Correo Argentino Oficial', '💬 Chat Directo en Vivo', '📦 Empaque Certificado']},
        ],
    },
    {
        'id': 'moda_atelier',
        'name': 'Moda & Accesorios Atelier',
        'industry': 'Moda y Accesorios',
        'preview_accent': '#18181B',
        'hero_bg': 'linear-gradient(135deg, #09090B 0%, #27272A 60%, #52525B 100%)',
        'card_style': 'rounded-xl',
        'font_style': 'sans',
        'default_blocks': [
            {'id': 'blk_marquee', 'type': 'marquee', 'enabled': True, 'text': 'NEW SEASON DROP · ENVÍO GRATIS SUPERANDO EL MÍNIMO · CAMBIOS FÁCILES'},
            {'id': 'blk_hero', 'type': 'hero', 'enabled': True, 'badge': 'TEMPORADA 2026', 'title': 'Diseño atemporal para todos los días', 'subtitle': 'Stock real por talle y color. Despacho prioritario al acreditar tu pago.', 'cta': 'Ver Colección'},
            {'id': 'blk_trust', 'type': 'trust_strip', 'enabled': True, 'items': ['✨ Talles Reales', '🚚 Envío a Sucursal o Domicilio', '💳 Mercado Pago & Transferencia', '🛡️ Compra Protegida']},
        ],
    },
    {
        'id': 'tech_dark',
        'name': 'Tecnología & Gadgets Dark',
        'industry': 'Tecnología',
        'preview_accent': '#0284C7',
        'hero_bg': 'linear-gradient(135deg, #020617 0%, #0F172A 55%, #0369A1 100%)',
        'card_style': 'rounded-2xl',
        'font_style': 'sans',
        'default_blocks': [
            {'id': 'blk_marquee', 'type': 'marquee', 'enabled': True, 'text': '⚡ GARANTÍA OFICIAL · FACTURA ELECTRÓNICA · ENVÍOS ASEGURADOS ⚡'},
            {'id': 'blk_hero', 'type': 'hero', 'enabled': True, 'badge': 'TECH STORE', 'title': 'Potencia y calidad garantizada', 'subtitle': 'Comprá online con cotización exacta de Correo Argentino y seguimiento en tiempo real.', 'cta': 'Ver Productos'},
            {'id': 'blk_trust', 'type': 'trust_strip', 'enabled': True, 'items': ['⚡ Despacho Express', '🛡️ Garantía Escrita', '💳 Mercado Pago', '📦 Doble Foto de Empaque']},
        ],
    },
    {
        'id': 'hogar_calido',
        'name': 'Hogar & Decoración Cálido',
        'industry': 'Hogar y Decoración',
        'preview_accent': '#B45309',
        'hero_bg': 'linear-gradient(135deg, #451A03 0%, #92400E 55%, #D97706 100%)',
        'card_style': 'rounded-3xl',
        'font_style': 'serif',
        'default_blocks': [
            {'id': 'blk_marquee', 'type': 'marquee', 'enabled': True, 'text': '🏡 RENOVÁ TUS ESPACIOS · ENVÍOS PROTEGIDOS A TODO EL PAÍS 🏡'},
            {'id': 'blk_hero', 'type': 'hero', 'enabled': True, 'badge': 'HOME & DECO', 'title': 'Detalles que transforman tu hogar', 'subtitle': 'Piezas seleccionadas con empaque reforzado y seguimiento paso a paso.', 'cta': 'Descubrir'},
            {'id': 'blk_trust', 'type': 'trust_strip', 'enabled': True, 'items': ['📦 Empaque Reforzado', '🚚 Correo Argentino', '💳 Transferencia con Descuento', '💬 Asesoramiento Directo']},
        ],
    },
    {
        'id': 'minimal_clean',
        'name': 'Minimalista Pro Ultra-Rápido',
        'industry': 'Multirrubro',
        'preview_accent': '#059669',
        'hero_bg': 'linear-gradient(135deg, #064E3B 0%, #059669 60%, #10B981 100%)',
        'card_style': 'rounded-2xl',
        'font_style': 'sans',
        'default_blocks': [
            {'id': 'blk_marquee', 'type': 'marquee', 'enabled': True, 'text': 'COMPRA RÁPIDA EN 30 SEGUNDOS · STOCK REAL EN VIVO'},
            {'id': 'blk_hero', 'type': 'hero', 'enabled': True, 'badge': 'TIENDA OFICIAL', 'title': 'Simple, claro y directo a tu puerta', 'subtitle': 'Elegí tus productos, calculá el envío al instante y recibí tu código de seguimiento.', 'cta': 'Comprar Ahora'},
            {'id': 'blk_trust', 'type': 'trust_strip', 'enabled': True, 'items': ['✅ Stock Real', '🚚 Envío Oficial', '💳 Pago Seguro', '⚡ Atención Rápida']},
        ],
    },
]


def get_template_by_id(template_id: str) -> dict:
    for t in STORE_TEMPLATES:
        if t['id'] == template_id:
            return t
    return STORE_TEMPLATES[0]


def get_or_init_builder_config(conn, user_id: int) -> dict:
    row = conn.execute('SELECT * FROM store_builder_configs WHERE user_id = ?', (user_id,)).fetchone()
    if row:
        try:
            draft = json.loads(row['draft_json'] or '{}')
        except Exception:
            draft = {}
        try:
            published = json.loads(row['published_json'] or '{}')
        except Exception:
            published = {}
        try:
            versions = json.loads(row['versions_json'] or '[]')
        except Exception:
            versions = []
        return {
            'template_id': row['template_id'] or 'belleza_pro',
            'draft': draft or {'template_id': 'belleza_pro', 'blocks': get_template_by_id('belleza_pro')['default_blocks']},
            'published': published,
            'versions': versions if isinstance(versions, list) else [],
            'updated_at': row['updated_at'],
        }
    tpl = STORE_TEMPLATES[0]
    default_cfg = {'template_id': tpl['id'], 'blocks': tpl['default_blocks']}
    return {
        'template_id': tpl['id'],
        'draft': default_cfg,
        'published': {},
        'versions': [],
        'updated_at': datetime.now(timezone.utc).isoformat(),
    }


def save_builder_draft(conn, user_id: int, template_id: str, blocks: list, publish: bool = False) -> dict:
    tpl = get_template_by_id(template_id)
    clean_blocks = []
    for b in (blocks if isinstance(blocks, list) else tpl['default_blocks'])[:12]:
        if isinstance(b, dict) and b.get('type'):
            clean_blocks.append(b)
    if not clean_blocks:
        clean_blocks = tpl['default_blocks']
    cfg_obj = {'template_id': tpl['id'], 'hero_bg': tpl['hero_bg'], 'preview_accent': tpl['preview_accent'], 'card_style': tpl['card_style'], 'font_style': tpl['font_style'], 'blocks': clean_blocks}
    now_iso = datetime.now(timezone.utc).isoformat()
    cur = get_or_init_builder_config(conn, user_id)
    published_obj = cfg_obj if publish else (cur['published'] or {})
    versions = list(cur['versions'] or [])
    if publish:
        versions.insert(0, {'version_id': 'v_' + now_iso.replace(':', '').replace('-', '')[:15], 'template_id': tpl['id'], 'published_at': now_iso, 'config': cfg_obj})
        versions = versions[:10]
    conn.execute(
        '''INSERT INTO store_builder_configs (user_id, template_id, draft_json, published_json, versions_json, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(user_id) DO UPDATE SET template_id = excluded.template_id, draft_json = excluded.draft_json,
           published_json = excluded.published_json, versions_json = excluded.versions_json, updated_at = excluded.updated_at''',
        (user_id, tpl['id'], json.dumps(cfg_obj, ensure_ascii=False), json.dumps(published_obj, ensure_ascii=False), json.dumps(versions, ensure_ascii=False), now_iso)
    )
    conn.commit()
    return get_or_init_builder_config(conn, user_id)
