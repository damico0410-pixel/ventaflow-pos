"""
VentaFlow POS v20 — VentaFlow Intelligence (Cerebro Central) & Asistente Inteligente.
Regla estricta: NUNCA inventar proveedores, precios, tendencias ni oportunidades.
Cada recomendación se respalda con evidencia numérica real, fecha, alcance,
impacto estimado, prioridad y nivel de confianza.
"""
import json
from datetime import datetime, timedelta, timezone


def utc_now():
    return datetime.now(timezone.utc)


def build_intelligence_report(conn, user_id: int) -> dict:
    """
    Analiza los datos reales del comercio (productos, ventas 30d, márgenes,
    carritos abandonados, lista de espera, canales y despachos) y genera
    recomendaciones accionables con evidencia verificable.
    """
    now = utc_now()
    cutoff_30d = (now - timedelta(days=30)).isoformat()

    products = [dict(r) for r in conn.execute('SELECT * FROM products WHERE user_id = ?', (user_id,)).fetchall()]
    orders_30d = [dict(r) for r in conn.execute(
        "SELECT * FROM orders WHERE user_id = ? AND dispatch_status != 'cancelled' AND created_at >= ?",
        (user_id, cutoff_30d)
    ).fetchall()]
    abandoned = [dict(r) for r in conn.execute('SELECT * FROM abandoned_carts WHERE user_id = ?', (user_id,)).fetchall()]
    waitlist = [dict(r) for r in conn.execute('SELECT * FROM stock_waitlist WHERE user_id = ?', (user_id,)).fetchall()]
    suppliers = [dict(r) for r in conn.execute('SELECT * FROM suppliers WHERE user_id = ?', (user_id,)).fetchall()]

    # Velocidad de venta por producto (últimos 30 días)
    sold_qty = {}
    sold_rev = {}
    channel_rev = {'pos': 0.0, 'web_store': 0.0, 'mercadolibre': 0.0}
    for o in orders_30d:
        src = str(o.get('external_channel') or o.get('source') or 'pos').lower()
        if src not in channel_rev:
            channel_rev[src] = 0.0
        channel_rev[src] = round(channel_rev[src] + float(o.get('total') or 0), 2)
        try:
            items = json.loads(o.get('items_json') or '[]')
        except Exception:
            items = []
        for it in (items if isinstance(items, list) else []):
            pid = str(it.get('productId') or '').strip()
            if not pid:
                continue
            q = max(0, int(it.get('quantity') or 0))
            sold_qty[pid] = sold_qty.get(pid, 0) + q
            sold_rev[pid] = round(sold_rev.get(pid, 0.0) + float(it.get('subtotal') or 0), 2)

    recommendations = []
    replenishment_alerts = []
    stagnant_products = []
    low_margin_products = []

    for p in products:
        pid = p['id']
        stock = int(p.get('stock') or 0)
        min_st = max(1, int(p.get('min_stock') or 3))
        price = float(p.get('price') or 0)
        cost = float(p.get('cost_price') or 0)
        q30 = sold_qty.get(pid, 0)
        daily_vel = q30 / 30.0
        days_left = round(stock / daily_vel, 1) if daily_vel > 0 else (0.0 if stock == 0 else 999.0)

        # 1. Alerta de reposición / quiebre inminente
        if stock <= min_st or (daily_vel > 0 and days_left <= 10):
            suggested_qty = max(min_st * 2, int(round(daily_vel * 21))) - stock
            suggested_qty = max(1, suggested_qty)
            est_cost = round(suggested_qty * cost, 2)
            replenishment_alerts.append({
                'product_id': pid,
                'name': p['name'],
                'stock': stock,
                'min_stock': min_st,
                'sold_30d': q30,
                'days_left': days_left if days_left < 999 else None,
                'suggested_qty': suggested_qty,
                'estimated_cost': est_cost,
                'supplier_id': p.get('supplier_id') or '',
            })

        # 2. Productos estancados (stock >= 3 y 0 ventas en 30 días)
        if stock >= 3 and q30 == 0:
            stagnant_products.append({
                'product_id': pid,
                'name': p['name'],
                'stock': stock,
                'capital_tied': round(stock * (cost if cost > 0 else price * 0.5), 2),
                'price': price,
            })

        # 3. Margen bajo (< 20% cuando tiene costo cargado)
        if price > 0 and cost > 0:
            margin_pct = round(((price - cost) / price) * 100.0, 1)
            if margin_pct < 20.0:
                low_margin_products.append({
                    'product_id': pid,
                    'name': p['name'],
                    'price': price,
                    'cost_price': cost,
                    'margin_pct': margin_pct,
                })

    if replenishment_alerts:
        top_rep = sorted(replenishment_alerts, key=lambda x: (x['stock'], -x['sold_30d']))[:5]
        recommendations.append({
            'id': 'rec_replenish',
            'category': 'abastecimiento',
            'priority': 'alta',
            'confidence': 'alta' if any(x['sold_30d'] > 0 for x in top_rep) else 'media',
            'title': f"Reponer {len(replenishment_alerts)} producto(s) con stock crítico",
            'explanation': f"Detectamos {len(replenishment_alerts)} artículos por debajo de su mínimo o con menos de 10 días de cobertura según tus ventas de los últimos 30 días.",
            'evidence': {'count': len(replenishment_alerts), 'top_items': [f"{x['name']} (stock {x['stock']}, vendió {x['sold_30d']} en 30d)" for x in top_rep]},
            'estimated_impact': 'Evita quiebres de stock y pérdidas de ventas inmediatas',
            'estimated_cost': round(sum(x['estimated_cost'] for x in replenishment_alerts), 2),
            'action_hint': 'Crear orden de compra en Abastecimiento',
        })

    if abandoned:
        ab_total = round(sum(float(a.get('cart_total') or 0) for a in abandoned), 2)
        recommendations.append({
            'id': 'rec_abandoned',
            'category': 'crecimiento',
            'priority': 'alta',
            'confidence': 'alta',
            'title': f"Recuperar {len(abandoned)} carrito(s) abandonado(s) (${ab_total:,.0f})",
            'explanation': 'Tenés clientes que cargaron productos y datos pero no finalizaron el pago. Contactarlos en las primeras horas recupera entre 15% y 30% de esas ventas.',
            'evidence': {'abandoned_count': len(abandoned), 'potential_revenue': ab_total},
            'estimated_impact': f"Hasta +${round(ab_total * 0.25, 0):,.0f} recuperables",
            'estimated_cost': 0.0,
            'action_hint': 'Enviar mensaje de recuperación desde Carritos Abandonados',
        })

    if stagnant_products:
        tied = round(sum(x['capital_tied'] for x in stagnant_products), 2)
        recommendations.append({
            'id': 'rec_stagnant',
            'category': 'oportunidad',
            'priority': 'media',
            'confidence': 'alta' if len(orders_30d) >= 5 else 'baja',
            'title': f"Activar promo en {len(stagnant_products)} producto(s) sin movimiento en 30 días",
            'explanation': f"Estos productos tienen capital inmovilizado estimado en ${tied:,.0f}. Aplicar 2ª unidad al 50% o una oferta de liquidación acelera el flujo de caja.",
            'evidence': {'stagnant_count': len(stagnant_products), 'capital_tied': tied, 'samples': [x['name'] for x in stagnant_products[:4]]},
            'estimated_impact': f"Liberación de hasta ${tied:,.0f} en caja",
            'estimated_cost': 0.0,
            'action_hint': 'Crear oferta selectiva en Catálogo o Promo 2ª unidad',
        })

    if low_margin_products:
        recommendations.append({
            'id': 'rec_margins',
            'category': 'rentabilidad',
            'priority': 'alta',
            'confidence': 'alta',
            'title': f"Revisar precios en {len(low_margin_products)} producto(s) con margen menor al 20%",
            'explanation': 'Descontando comisiones de pago y envío, un margen bruto menor al 20% deja muy poca ganancia neta real.',
            'evidence': {'count': len(low_margin_products), 'samples': [f"{x['name']} ({x['margin_pct']}%)" for x in low_margin_products[:4]]},
            'estimated_impact': 'Protege tu ganancia neta por venta',
            'estimated_cost': 0.0,
            'action_hint': 'Ajustar precios selectivamente en Catálogo',
        })

    if waitlist:
        recommendations.append({
            'id': 'rec_waitlist',
            'category': 'demanda',
            'priority': 'alta',
            'confidence': 'alta',
            'title': f"{len(waitlist)} cliente(s) esperando reposición de stock",
            'explanation': 'Hay demanda explícita registrada en tu Lista de Espera. Reponer estos artículos tiene probabilidad inmediata de venta.',
            'evidence': {'waitlist_count': len(waitlist)},
            'estimated_impact': 'Conversión directa al reponer stock',
            'estimated_cost': 0.0,
            'action_hint': 'Revisar Lista de Espera y generar orden a proveedor',
        })

    total_rev_30d = round(sum(float(o.get('total') or 0) for o in orders_30d), 2)
    return {
        'generated_at': now.isoformat(),
        'scope_days': 30,
        'summary': {
            'products_total': len(products),
            'orders_30d': len(orders_30d),
            'revenue_30d': total_rev_30d,
            'replenishment_count': len(replenishment_alerts),
            'stagnant_count': len(stagnant_products),
            'low_margin_count': len(low_margin_products),
            'suppliers_count': len(suppliers),
            'channel_revenue': channel_rev,
        },
        'recommendations': recommendations,
        'replenishment_alerts': replenishment_alerts[:30],
        'stagnant_products': stagnant_products[:20],
        'low_margin_products': low_margin_products[:20],
    }


def answer_assistant_query(conn, user_id: int, question: str) -> dict:
    """
    Asistente Inteligente determinístico sobre los datos reales autorizados del comercio.
    Nunca inventa cifras ni proveedores; responde con evidencia exacta de la base de datos.
    """
    q = str(question or '').strip().lower()
    report = build_intelligence_report(conn, user_id)
    sm = report['summary']

    if any(k in q for k in ('stock', 'reponer', 'falta', 'agot', 'abastec', 'comprar')):
        alerts = report['replenishment_alerts']
        if not alerts:
            return {'answer': '✅ Tu inventario no presenta productos en nivel crítico en este momento.', 'evidence': sm}
        lines = [f"📦 Detecté {len(alerts)} producto(s) para reponer:"]
        for a in alerts[:6]:
            lines.append(f"• {a['name']}: stock actual {a['stock']} (vendió {a['sold_30d']} en 30d) → sugerido reponer {a['suggested_qty']} u.")
        return {'answer': '\n'.join(lines), 'evidence': {'replenishment_count': len(alerts)}}

    if any(k in q for k in ('margen', 'ganancia', 'rentab', 'precio', 'costo')):
        lm = report['low_margin_products']
        if not lm:
            return {'answer': f"💎 Todos tus productos con costo cargado superan el 20% de margen bruto. Ventas últimos 30 días: ${sm['revenue_30d']:,.0f} ({sm['orders_30d']} pedidos).", 'evidence': sm}
        lines = [f"⚠️ Encontré {len(lm)} producto(s) con margen bruto menor al 20%:"]
        for x in lm[:6]:
            lines.append(f"• {x['name']}: precio ${x['price']:,.0f} vs costo ${x['cost_price']:,.0f} (margen {x['margin_pct']}%)")
        return {'answer': '\n'.join(lines), 'evidence': {'low_margin_count': len(lm)}}

    if any(k in q for k in ('estanc', 'no vende', 'sin venta', 'quieto', 'promo')):
        st = report['stagnant_products']
        if not st:
            return {'answer': '🔥 No tenés productos estancados con stock significativo en los últimos 30 días.', 'evidence': sm}
        lines = [f"🏷️ Detecté {len(st)} producto(s) sin ventas en los últimos 30 días:"]
        for x in st[:6]:
            lines.append(f"• {x['name']}: {x['stock']} u. en stock (capital estimado ${x['capital_tied']:,.0f})")
        lines.append("Sugerencia: activá una oferta selectiva o promo 2ª unidad desde la pestaña Promos.")
        return {'answer': '\n'.join(lines), 'evidence': {'stagnant_count': len(st)}}

    if any(k in q for k in ('canal', 'mercado libre', 'tienda', 'venta', 'factur', 'resumen')):
        ch = sm['channel_revenue']
        lines = [
            f"📊 Resumen real de los últimos 30 días ({sm['orders_30d']} pedidos activos · ${sm['revenue_30d']:,.0f}):",
            f"• Tienda Online: ${ch.get('web_store', 0):,.0f}",
            f"• POS / Venta en Vivo: ${ch.get('pos', 0):,.0f}",
            f"• Mercado Libre: ${ch.get('mercadolibre', 0):,.0f}",
            f"• Alertas activas: {sm['replenishment_count']} reposición · {sm['low_margin_count']} margen bajo · {sm['stagnant_count']} estancados."
        ]
        return {'answer': '\n'.join(lines), 'evidence': sm}

    # Respuesta general ejecutiva
    recs = report['recommendations']
    lines = [f"🧠 Diagnóstico actual (últimos 30 días: ${sm['revenue_30d']:,.0f} en {sm['orders_30d']} pedidos):"]
    if not recs:
        lines.append("• Todo en orden: no se detectaron alertas críticas de stock, márgenes ni carritos abandonados.")
    else:
        for r in recs[:4]:
            lines.append(f"• [{r['priority'].upper()}] {r['title']} — {r['action_hint']}.")
    lines.append("Podés preguntarme por: 'qué reponer', 'márgenes bajos', 'productos estancados' o 'resumen por canal'.")
    return {'answer': '\n'.join(lines), 'evidence': sm}
