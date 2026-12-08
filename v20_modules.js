/* VentaFlow POS v20.1 — Modular Ecosystem UI
 * - Centro de Integraciones (MP, Correo Argentino, ARCA WSAA/WSFEv1, Mercado Libre)
 * - Botón Facturar ARCA directo en pedidos
 * - VentaFlow Intelligence + Asistente Inteligente + Proveedores + OC 1-clic
 * - Control de Caja por Turnos (Apertura / Cierre)
 * - Constructor Visual de Tiendas (Plantillas, Bloques reordenables, Countdown, Banner, Live Preview)
 */

// ================= CENTRO DE INTEGRACIONES (ARCA + ML + MP + CORREO) =================
async function renderIntegrationsHubTab() {
  const box = document.getElementById('v20-hub-providers');
  const evBox = document.getElementById('v20-hub-events');
  if (!box) return;
  box.innerHTML = '<div class="col-span-2 text-center py-6 text-slate-400 font-bold">Cargando estado real de integraciones...</div>';
  try {
    const data = await api('/api/v20/integrations/hub');
    const providers = data.providers || [];
    box.innerHTML = providers.map(p => {
      const stMap = {
        connected: ['🟢 Conectado y Verificado', 'bg-emerald-100 text-emerald-800 border-emerald-200'],
        partial: ['🟡 Parcial (Falta credencial)', 'bg-amber-100 text-amber-900 border-amber-200'],
        configured_unverified: ['🟡 Configurado (Pendiente prueba)', 'bg-amber-100 text-amber-900 border-amber-200'],
        error: ['🔴 Error de Conexión', 'bg-rose-100 text-rose-800 border-rose-200'],
        disconnected: ['⚪ Desconectado', 'bg-slate-100 text-slate-600 border-slate-200']
      };
      const [stLbl, stCls] = stMap[p.status] || stMap.disconnected;
      const caps = (p.capabilities || []).map(c => `<li class="text-[10px] text-slate-600">✓ ${esc(c)}</li>`).join('');
      const lims = (p.limitations || []).map(l => `<li class="text-[10px] text-amber-700">• ${esc(l)}</li>`).join('');
      let actionBtn = '';
      if (p.provider === 'arca') {
        actionBtn = `
          <button type="button" onclick="openV20ArcaPanel()" class="px-3 py-1.5 rounded-xl bg-slate-900 text-white font-black text-[10px]">⚙️ Configurar ARCA</button>
          <button type="button" onclick="testV20Integration('arca')" class="px-3 py-1.5 rounded-xl bg-purple-100 text-purple-900 font-extrabold text-[10px]">🧪 Probar WSAA</button>`;
      } else if (p.provider === 'mercadolibre') {
        actionBtn = `
          <button type="button" onclick="openV20MlPanel()" class="px-3 py-1.5 rounded-xl bg-amber-400 text-slate-950 font-black text-[10px]">⚡ Panel Mercado Libre</button>
          <button type="button" onclick="testV20Integration('mercadolibre')" class="px-3 py-1.5 rounded-xl bg-slate-100 text-slate-800 font-extrabold text-[10px]">🧪 Probar Token</button>`;
      } else if (p.provider === 'mercadopago') {
        actionBtn = `<button type="button" onclick="openMPGuideModal()" class="px-3 py-1.5 rounded-xl bg-sky-600 text-white font-black text-[10px]">⚙️ Configurar MP</button>`;
      } else if (p.provider === 'correo_argentino') {
        actionBtn = `<button type="button" onclick="switchTab('settings')" class="px-3 py-1.5 rounded-xl bg-indigo-600 text-white font-black text-[10px]">⚙️ Credenciales MiCorreo</button>`;
      }
      return `
        <div class="bg-white rounded-2xl p-4 border border-slate-200 shadow-sm space-y-2.5 flex flex-col justify-between">
          <div class="space-y-2">
            <div class="flex items-start justify-between gap-2">
              <div>
                <span class="text-[9px] font-black uppercase tracking-wider text-purple-600">${esc(p.category || '')}</span>
                <h3 class="font-black text-sm text-slate-900">${esc(p.name)}</h3>
              </div>
              <span class="px-2 py-0.5 rounded-full text-[9px] font-black border shrink-0 ${stCls}">${stLbl}</span>
            </div>
            <div class="text-[10px] text-slate-500 font-semibold">Entorno: <b class="uppercase">${esc(p.environment || '—')}</b></div>
            <ul class="space-y-0.5">${caps}</ul>
            ${lims ? `<ul class="space-y-0.5 pt-1 border-t border-slate-100">${lims}</ul>` : ''}
            ${p.last_error ? `<div class="p-2 rounded-xl bg-rose-50 border border-rose-200 text-[10px] text-rose-700 font-bold">⚠️ ${esc(p.last_error)}</div>` : ''}
          </div>
          <div class="flex flex-wrap gap-1.5 pt-2 border-t border-slate-100">${actionBtn}</div>
        </div>
      `;
    }).join('');

    if (evBox) {
      const evs = data.events || [];
      evBox.innerHTML = evs.length
        ? evs.slice(0, 12).map(e => `
            <div class="flex items-start justify-between gap-2 py-1.5 border-b border-slate-100 text-[11px]">
              <div class="min-w-0">
                <span class="font-black uppercase text-[9px] px-1.5 py-0.5 rounded ${e.level === 'error' ? 'bg-rose-100 text-rose-700' : 'bg-purple-100 text-purple-800'}">${esc(e.provider)}</span>
                <span class="font-bold text-slate-800 ml-1">${esc(e.message)}</span>
              </div>
              <span class="text-[9px] text-slate-400 shrink-0">${e.created_at ? new Date(e.created_at).toLocaleString('es-AR') : ''}</span>
            </div>`).join('')
        : '<p class="text-slate-400 text-center py-4">Sin eventos de integración registrados todavía.</p>';
    }
    loadV20ArcaInvoices();
    loadV20MlPanelData();
  } catch (err) {
    box.innerHTML = `<div class="col-span-2 p-4 rounded-2xl bg-rose-50 text-rose-700 font-bold">${esc(err.message || 'Error cargando integraciones')}</div>`;
  }
}

async function testV20Integration(provider) {
  try {
    showToast(`🧪 Probando conexión real con ${provider.toUpperCase()}...`);
    const res = await api('/api/v20/integrations/test', { method: 'POST', body: JSON.stringify({ provider }) });
    showToast(res.ok ? `🟢 ${provider.toUpperCase()} verificado correctamente` : (res.error || 'Error'));
    renderIntegrationsHubTab();
  } catch (err) {
    showToast(err.message || 'Falló la verificación de conexión', 'error');
    renderIntegrationsHubTab();
  }
}

function openV20ArcaPanel() {
  document.getElementById('v20-arca-panel')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function openV20MlPanel() {
  document.getElementById('v20-ml-panel')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function saveV20ArcaConfig(e) {
  e.preventDefault();
  try {
    const payload = {
      cuit: document.getElementById('arca-cuit')?.value || '',
      pto_vta: Number(document.getElementById('arca-ptovta')?.value || 1),
      environment: document.getElementById('arca-env')?.value || 'homologacion',
      condicion_fiscal: document.getElementById('arca-cond')?.value || 'Monotributo',
      default_cbte_tipo: Number(document.getElementById('arca-cbte-tipo')?.value || 11),
      cert_pem: document.getElementById('arca-cert-pem')?.value || '',
      key_pem: document.getElementById('arca-key-pem')?.value || '',
    };
    await api('/api/v20/arca/config', { method: 'POST', body: JSON.stringify(payload) });
    if (document.getElementById('arca-cert-pem')) document.getElementById('arca-cert-pem').value = '';
    if (document.getElementById('arca-key-pem')) document.getElementById('arca-key-pem').value = '';
    showToast('✅ Configuración ARCA cifrada con AES-256-GCM y guardada. Ahora tocá Probar WSAA.');
    renderIntegrationsHubTab();
  } catch (err) {
    showToast(err.message || 'Error guardando ARCA', 'error');
  }
}

window._v20IssueArca = async function (orderId) {
  if (!orderId) return;
  try {
    showToast('🧾 Conectando con ARCA (WSAA + WSFEv1)...');
    const res = await api('/api/v20/arca/issue', {
      method: 'POST',
      body: JSON.stringify({ order_id: orderId })
    });
    const inv = res.invoice || {};
    const idx = (state.orders || []).findIndex(o => o.id === orderId);
    if (idx >= 0 && inv.id) state.orders[idx].fiscal_invoice_id = inv.id;
    renderDispatchesList();
    loadV20ArcaInvoices();
    showToast(res.duplicate ? `📄 Comprobante ya emitido: CAE ${inv.cae || ''}` : `✅ Factura ARCA autorizada · CAE ${inv.cae || ''}`);
  } catch (err) {
    showToast(err.message || 'No se pudo emitir el comprobante ARCA', 'error');
  }
};

async function loadV20ArcaInvoices() {
  const box = document.getElementById('v20-arca-invoices-list');
  if (!box) return;
  try {
    const data = await api('/api/v20/arca/invoices');
    const list = data.invoices || [];
    const tipos = data.cbte_tipos || {};
    box.innerHTML = list.length
      ? list.slice(0, 15).map(inv => `
          <div class="p-2.5 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between gap-2 text-[11px]">
            <div>
              <div class="font-black text-slate-900">${esc(tipos[inv.cbte_tipo] || ('Cbte ' + inv.cbte_tipo))} ${String(inv.pto_vta).padStart(4,'0')}-${String(inv.cbte_nro).padStart(8,'0')}</div>
              <div class="text-[10px] text-slate-500">${esc(inv.receptor_nombre)} · CAE: <span class="font-mono font-bold">${esc(inv.cae || 'Pendiente')}</span> (${esc(inv.environment)})</div>
            </div>
            <div class="text-right">
              <div class="font-black text-purple-800">${esc(formatCurrency(inv.imp_total))}</div>
              ${inv.qr_url ? `<a href="${esc(inv.qr_url)}" target="_blank" class="text-[10px] font-bold text-sky-700 underline">Ver QR ARCA ↗</a>` : `<span class="text-[9px] font-bold text-rose-600">${esc(inv.status)}</span>`}
            </div>
          </div>`).join('')
      : '<p class="text-slate-400 text-center py-3 text-[11px]">Todavía no emitiste comprobantes fiscales ARCA.</p>';
  } catch {}
}

async function loadV20MlPanelData() {
  const box = document.getElementById('v20-ml-status-box');
  if (!box) return;
  try {
    const data = await api('/api/v20/ml/status');
    const acct = data.account;
    const listings = data.listings || [];
    const orders = data.orders || [];
    box.innerHTML = `
      <div class="grid grid-cols-3 gap-2 text-center">
        <div class="p-2.5 rounded-xl bg-amber-50 border border-amber-200"><span class="text-[9px] font-black text-amber-800 uppercase block">Cuenta ML</span><span class="font-black text-xs text-slate-900">${esc(acct?.nickname || 'Sin vincular')}</span></div>
        <div class="p-2.5 rounded-xl bg-slate-50 border border-slate-200"><span class="text-[9px] font-black text-slate-500 uppercase block">Publicaciones</span><span class="font-black text-sm text-slate-900">${listings.length}</span></div>
        <div class="p-2.5 rounded-xl bg-slate-50 border border-slate-200"><span class="text-[9px] font-black text-slate-500 uppercase block">Ventas ML</span><span class="font-black text-sm text-slate-900">${orders.length}</span></div>
      </div>
      ${data.oauth_ready
        ? `<a href="${esc(data.oauth_url)}" target="_blank" class="block w-full text-center py-2.5 rounded-xl bg-amber-400 hover:bg-amber-500 text-slate-950 font-black text-xs shadow">🔗 Vincular Cuenta Oficial de Mercado Libre (OAuth)</a>`
        : `<div class="p-2.5 rounded-xl bg-amber-50 border border-amber-200 text-[10px] text-amber-900 font-semibold">Para activar la vinculación OAuth en 1 clic, configurá <b>ML_CLIENT_ID</b> y <b>ML_CLIENT_SECRET</b> en las variables de entorno de Render.</div>`
      }
    `;
  } catch {}
}

async function saveV20MlSafetyStock() {
  try {
    const safety_stock = Number(document.getElementById('ml-safety-stock')?.value || 0);
    const auto_sync_stock = Boolean(document.getElementById('ml-auto-sync')?.checked);
    await api('/api/v20/ml/config', { method: 'POST', body: JSON.stringify({ safety_stock, auto_sync_stock }) });
    showToast('✅ Reglas de sincronización Mercado Libre guardadas');
    loadV20MlPanelData();
  } catch (err) {
    showToast(err.message || 'Error guardando reglas ML', 'error');
  }
}

// ================= VENTAFLOW INTELLIGENCE + ABASTECIMIENTO =================
let _v20LastIntelReport = null;

async function renderV20IntelligenceTab() {
  const recBox = document.getElementById('v20-intel-recs');
  const sumBox = document.getElementById('v20-intel-summary');
  if (!recBox) return;
  recBox.innerHTML = '<p class="text-center py-5 text-slate-400 font-bold">Analizando ventas, rotación, márgenes y stock real...</p>';
  try {
    const rep = await api('/api/v20/intelligence/report');
    _v20LastIntelReport = rep;
    const sm = rep.summary || {};
    if (sumBox) {
      sumBox.innerHTML = `
        <div class="p-3 rounded-2xl bg-purple-50 border border-purple-200"><span class="text-[9px] font-black uppercase text-purple-700 block">Facturación 30d</span><span class="text-base font-black text-purple-950">${esc(formatCurrency(sm.revenue_30d || 0))}</span></div>
        <div class="p-3 rounded-2xl bg-rose-50 border border-rose-200"><span class="text-[9px] font-black uppercase text-rose-700 block">Stock Crítico</span><span class="text-base font-black text-rose-900">${Number(sm.replenishment_count || 0)}</span></div>
        <div class="p-3 rounded-2xl bg-amber-50 border border-amber-200"><span class="text-[9px] font-black uppercase text-amber-700 block">Estancados 30d</span><span class="text-base font-black text-amber-900">${Number(sm.stagnant_count || 0)}</span></div>
        <div class="p-3 rounded-2xl bg-sky-50 border border-sky-200"><span class="text-[9px] font-black uppercase text-sky-700 block">Margen &lt; 20%</span><span class="text-base font-black text-sky-900">${Number(sm.low_margin_count || 0)}</span></div>
      `;
    }
    const autoPoBtn = document.getElementById('btn-v20-auto-po');
    if (autoPoBtn) autoPoBtn.classList.toggle('hidden', !(rep.replenishment_alerts && rep.replenishment_alerts.length));

    const recs = rep.recommendations || [];
    recBox.innerHTML = recs.length
      ? recs.map(r => `
          <div class="p-3.5 rounded-2xl bg-white border ${r.priority === 'alta' ? 'border-rose-200' : 'border-purple-200'} shadow-sm space-y-1.5">
            <div class="flex items-center justify-between gap-2 flex-wrap">
              <span class="font-black text-xs text-slate-900">${esc(r.title)}</span>
              <div class="flex items-center gap-1">
                <span class="px-2 py-0.5 rounded-full text-[9px] font-black uppercase ${r.priority === 'alta' ? 'bg-rose-100 text-rose-700' : 'bg-amber-100 text-amber-800'}">Prioridad ${esc(r.priority)}</span>
                <span class="px-2 py-0.5 rounded-full text-[9px] font-bold bg-slate-100 text-slate-600">Confianza ${esc(r.confidence)}</span>
              </div>
            </div>
            <p class="text-[11px] text-slate-600 leading-relaxed">${esc(r.explanation)}</p>
            <div class="text-[10px] font-bold text-emerald-700">📈 Impacto: ${esc(r.estimated_impact)} · 👉 ${esc(r.action_hint)}</div>
          </div>`).join('')
      : '<div class="p-5 rounded-2xl bg-emerald-50 border border-emerald-200 text-emerald-900 font-bold text-center">✅ ¡Excelente salud comercial! No se detectaron alertas críticas en los últimos 30 días.</div>';

    loadV20SuppliersAndPOs();
  } catch (err) {
    recBox.innerHTML = `<div class="p-4 rounded-2xl bg-rose-50 text-rose-700 font-bold">${esc(err.message || 'Error cargando diagnóstico')}</div>`;
  }
}

async function createSuggestedPurchaseOrderFromIntel() {
  const alerts = _v20LastIntelReport?.replenishment_alerts || [];
  if (!alerts.length) return showToast('No hay faltantes detectados en este momento');
  const items = alerts.slice(0, 20).map(a => ({
    product_id: a.product_id,
    qty: Math.max(1, Number(a.suggested_qty || 1)),
    unit_cost: a.suggested_qty > 0 ? Math.round((Number(a.estimated_cost || 0) / a.suggested_qty) * 100) / 100 : 0
  }));
  try {
    await api('/api/v20/purchase-orders', {
      method: 'POST',
      body: JSON.stringify({ supplier_name: 'Reposición Sugerida Intelligence', items, notes: 'Generada automáticamente desde alertas 30d' })
    });
    showToast(`📦 Orden de compra sugerida creada (${items.length} productos) ✅`);
    loadV20SuppliersAndPOs();
  } catch (err) {
    showToast(err.message || 'No se pudo generar la orden de compra', 'error');
  }
}

async function askV20Assistant(e) {
  e.preventDefault();
  const inp = document.getElementById('v20-assistant-input');
  const out = document.getElementById('v20-assistant-answer');
  const q = (inp?.value || '').trim();
  if (!q || !out) return;
  out.innerText = 'Analizando datos reales de tu comercio...';
  out.classList.remove('hidden');
  try {
    const res = await api('/api/v20/intelligence/ask', { method: 'POST', body: JSON.stringify({ question: q }) });
    out.innerText = res.answer || 'Sin respuesta';
  } catch (err) {
    out.innerText = err.message || 'Error consultando al asistente';
  }
}

async function loadV20SuppliersAndPOs() {
  const supBox = document.getElementById('v20-suppliers-list');
  const poBox = document.getElementById('v20-pos-list');
  try {
    const [sData, poData] = await Promise.all([api('/api/v20/suppliers'), api('/api/v20/purchase-orders')]);
    const sups = sData.suppliers || [];
    const pos = poData.purchase_orders || [];
    if (supBox) {
      supBox.innerHTML = sups.length
        ? sups.map(s => `
            <div class="p-2.5 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between gap-2 text-[11px]">
              <div><b class="text-slate-900">${esc(s.name)}</b> <span class="text-[10px] text-slate-500">${esc(s.phone || '')} · Demora ${Number(s.lead_time_days)}d</span></div>
              <button type="button" onclick="deleteV20Supplier('${esc(s.id)}')" class="text-rose-600 font-bold text-[10px]">🗑️</button>
            </div>`).join('')
        : '<p class="text-slate-400 text-[11px] text-center py-2">Aún no cargaste proveedores reales.</p>';
    }
    if (poBox) {
      poBox.innerHTML = pos.length
        ? pos.slice(0, 12).map(po => `
            <div class="p-2.5 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between gap-2 text-[11px]">
              <div>
                <b class="text-slate-900">${esc(po.supplier_name)}</b>
                <span class="px-1.5 py-0.5 rounded-full text-[9px] font-black ${po.status === 'received' ? 'bg-emerald-100 text-emerald-700' : 'bg-amber-100 text-amber-800'}">${po.status === 'received' ? 'RECIBIDA' : 'EN CAMINO'}</span>
                <div class="text-[10px] text-slate-500">Costo total: ${esc(formatCurrency(po.total_cost))}</div>
              </div>
              ${po.status !== 'received' ? `<button type="button" onclick="receiveV20PurchaseOrder('${esc(po.id)}')" class="px-2.5 py-1.5 rounded-xl bg-emerald-600 text-white font-black text-[10px]">📦 Recibir y Sumar Stock</button>` : ''}
            </div>`).join('')
        : '<p class="text-slate-400 text-[11px] text-center py-2">Sin órdenes de compra registradas.</p>';
    }
  } catch {}
}

async function createV20Supplier(e) {
  e.preventDefault();
  const name = (document.getElementById('sup-name')?.value || '').trim();
  const phone = (document.getElementById('sup-phone')?.value || '').trim();
  const lead_time_days = Number(document.getElementById('sup-lead')?.value || 5);
  if (!name) return showToast('Ingresá el nombre del proveedor', 'error');
  try {
    await api('/api/v20/suppliers', { method: 'POST', body: JSON.stringify({ name, phone, lead_time_days }) });
    document.getElementById('sup-name').value = '';
    document.getElementById('sup-phone').value = '';
    showToast('✅ Proveedor guardado');
    loadV20SuppliersAndPOs();
  } catch (err) {
    showToast(err.message || 'Error guardando proveedor', 'error');
  }
}

async function deleteV20Supplier(id) {
  try {
    await api(`/api/v20/suppliers/${encodeURIComponent(id)}`, { method: 'DELETE' });
    loadV20SuppliersAndPOs();
  } catch {}
}

async function receiveV20PurchaseOrder(id) {
  try {
    await api(`/api/v20/purchase-orders/${encodeURIComponent(id)}/receive`, { method: 'POST', body: '{}' });
    showToast('📦 Orden recibida: stock y costos actualizados automáticamente ✅');
    loadV20SuppliersAndPOs();
    renderV20IntelligenceTab();
  } catch (err) {
    showToast(err.message || 'Error recibiendo orden', 'error');
  }
}

// ================= CONTROL DE CAJA / TURNOS (v20.1) =================
window._v20LoadCashShifts = async function () {
  const box = document.getElementById('v20-cash-shift-body');
  if (!box) return;
  try {
    const data = await api('/api/v20/cash-shifts');
    const openSh = data.open_shift;
    const list = data.shifts || [];
    if (openSh) {
      box.innerHTML = `
        <div class="p-3 rounded-2xl bg-emerald-50 border border-emerald-200 space-y-2">
          <div class="flex items-center justify-between text-xs font-black text-emerald-900">
            <span>🟢 Turno de Caja Abierto</span>
            <span>Fondo inicial: ${esc(formatCurrency(openSh.opening_cash))}</span>
          </div>
          <div class="flex gap-2">
            <input id="v20-cash-close-amt" type="number" min="0" step="100" placeholder="Efectivo contado al cierre ($)" class="flex-1 px-3 py-2 rounded-xl border border-emerald-300 bg-white font-black text-xs">
            <button type="button" onclick="closeV20CashShift()" class="px-4 py-2 rounded-xl bg-slate-900 text-white font-black text-xs shrink-0">🔒 Cerrar Turno</button>
          </div>
        </div>`;
    } else {
      const last = list[0];
      box.innerHTML = `
        <div class="flex flex-wrap gap-2 items-center">
          <input id="v20-cash-open-amt" type="number" min="0" step="100" placeholder="Fondo inicial en caja ($)" class="flex-1 px-3 py-2 rounded-xl border border-slate-200 bg-slate-50 font-black text-xs">
          <button type="button" onclick="openV20CashShift()" class="px-4 py-2 rounded-xl bg-emerald-600 text-white font-black text-xs shrink-0">🟢 Abrir Turno de Caja</button>
        </div>
        ${last ? `<div class="mt-2 p-2.5 rounded-xl bg-slate-50 border border-slate-200 text-[10px] text-slate-600">Último cierre: Efectivo <b>${esc(formatCurrency(last.sales_cash))}</b> · Transf. <b>${esc(formatCurrency(last.sales_transfer))}</b> · MP <b>${esc(formatCurrency(last.sales_mp))}</b> · ML <b>${esc(formatCurrency(last.sales_ml))}</b></div>` : ''}`;
    }
  } catch {}
};

async function openV20CashShift() {
  const opening_cash = Number(document.getElementById('v20-cash-open-amt')?.value || 0);
  try {
    await api('/api/v20/cash-shifts/open', { method: 'POST', body: JSON.stringify({ opening_cash }) });
    showToast('🟢 Turno de caja abierto');
    window._v20LoadCashShifts();
  } catch (err) {
    showToast(err.message || 'No se pudo abrir caja', 'error');
  }
}

async function closeV20CashShift() {
  const closing_cash = Number(document.getElementById('v20-cash-close-amt')?.value || 0);
  try {
    const res = await api('/api/v20/cash-shifts/close', { method: 'POST', body: JSON.stringify({ closing_cash }) });
    const sh = res.shift || {};
    showToast(`🔒 Turno cerrado · MP ${formatCurrency(sh.sales_mp)} · Efectivo ${formatCurrency(sh.sales_cash)}`);
    window._v20LoadCashShifts();
  } catch (err) {
    showToast(err.message || 'No se pudo cerrar caja', 'error');
  }
}

// ================= CONSTRUCTOR VISUAL DE TIENDAS (PLANTILLAS + BLOQUES + PREVIEW + VERSIONES) =================
let _v20BuilderTemplates = [];
let _v20BuilderDraft = null;
let _v20PreviewMode = 'desktop';

async function renderV20StoreBuilder() {
  const tplBox = document.getElementById('v20-builder-templates');
  const verBox = document.getElementById('v20-builder-versions');
  if (!tplBox) return;
  try {
    const data = await api('/api/v20/store-builder');
    _v20BuilderTemplates = data.templates || [];
    const b = data.builder || {};
    _v20BuilderDraft = b.draft || { template_id: 'belleza_pro', blocks: (_v20BuilderTemplates[0]?.default_blocks || []) };
    renderV20StoreBuilderBlocksOnly();

    if (verBox) {
      const vers = b.versions || [];
      verBox.innerHTML = vers.length
        ? vers.slice(0, 6).map(v => `
            <div class="flex items-center justify-between gap-2 py-1.5 border-b border-slate-100 text-[11px]">
              <span><b>${esc(v.template_id)}</b> · ${v.published_at ? new Date(v.published_at).toLocaleString('es-AR') : ''}</span>
              <button type="button" onclick="restoreV20BuilderVersion('${esc(v.version_id)}')" class="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-800 font-bold text-[10px]">↩️ Restaurar</button>
            </div>`).join('')
        : '<p class="text-[10px] text-slate-400">Aún no publicaste versiones personalizadas.</p>';
    }
  } catch {}
}

function selectV20BuilderTemplate(tplId) {
  const tpl = _v20BuilderTemplates.find(x => x.id === tplId);
  if (!tpl) return;
  _v20BuilderDraft = { template_id: tpl.id, blocks: JSON.parse(JSON.stringify(tpl.default_blocks || [])) };
  renderV20StoreBuilderBlocksOnly();
}

function moveV20BuilderBlock(idx, dir) {
  if (!_v20BuilderDraft || !Array.isArray(_v20BuilderDraft.blocks)) return;
  const target = idx + dir;
  if (target < 0 || target >= _v20BuilderDraft.blocks.length) return;
  const arr = _v20BuilderDraft.blocks;
  [arr[idx], arr[target]] = [arr[target], arr[idx]];
  renderV20BuilderBlocksEditor();
  renderV20BuilderPreview();
}

function addV20BuilderBlock(type) {
  if (!_v20BuilderDraft) return;
  if (!Array.isArray(_v20BuilderDraft.blocks)) _v20BuilderDraft.blocks = [];
  if (type === 'countdown') {
    _v20BuilderDraft.blocks.push({ id: 'blk_cd_' + Date.now(), type: 'countdown', enabled: true, title: '⚡ OFERTA RELÁMPAGO 24HS', minutes: 180 });
  } else if (type === 'banner') {
    _v20BuilderDraft.blocks.push({ id: 'blk_ban_' + Date.now(), type: 'banner', enabled: true, title: '🎁 Envío Gratis superando el mínimo', subtitle: 'Aprovechá hoy con todas las tarjetas' });
  }
  renderV20BuilderBlocksEditor();
  renderV20BuilderPreview();
}

function setV20PreviewMode(mode) {
  _v20PreviewMode = mode === 'mobile' ? 'mobile' : 'desktop';
  renderV20BuilderPreview();
}

function renderV20BuilderPreview() {
  const pv = document.getElementById('v20-builder-preview');
  if (!pv || !_v20BuilderDraft) return;
  const tpl = _v20BuilderTemplates.find(t => t.id === _v20BuilderDraft.template_id) || _v20BuilderTemplates[0] || {};
  const blocks = (_v20BuilderDraft.blocks || []).filter(b => b.enabled !== false);
  const widthCls = _v20PreviewMode === 'mobile' ? 'max-w-[300px] mx-auto' : 'w-full';
  pv.innerHTML = `
    <div class="${widthCls} rounded-2xl overflow-hidden border border-slate-200 shadow-sm bg-white transition-all">
      ${blocks.map(b => {
        if (b.type === 'marquee') {
          return `<div class="bg-slate-900 text-white text-[9px] font-black tracking-wider px-3 py-1.5 text-center truncate">${esc(b.text || '')}</div>`;
        }
        if (b.type === 'hero') {
          return `<div class="p-4 text-white text-center space-y-1" style="background:${tpl.hero_bg || '#6D28D9'}"><div class="text-[9px] font-bold uppercase opacity-80">${esc(b.badge || 'TIENDA')}</div><div class="font-black text-sm leading-tight">${esc(b.title || '')}</div><div class="text-[10px] opacity-90">${esc(b.subtitle || '')}</div></div>`;
        }
        if (b.type === 'countdown') {
          return `<div class="bg-rose-600 text-white px-3 py-1.5 text-center text-[10px] font-black">⏱️ ${esc(b.title || 'OFERTA')} · ${Number(b.minutes || 60)} min</div>`;
        }
        if (b.type === 'banner') {
          return `<div class="bg-amber-50 border-y border-amber-200 px-3 py-2 text-center"><div class="font-black text-[11px] text-amber-950">${esc(b.title || '')}</div><div class="text-[9px] text-amber-800">${esc(b.subtitle || '')}</div></div>`;
        }
        return `<div class="bg-slate-50 px-3 py-1.5 text-center text-[9px] font-bold text-slate-600">💳 Pago MP · 🚚 Correo Oficial · 💬 Chat Vivo</div>`;
      }).join('')}
    </div>`;
}

function renderV20StoreBuilderBlocksOnly() {
  const tplBox = document.getElementById('v20-builder-templates');
  if (tplBox) {
    tplBox.innerHTML = _v20BuilderTemplates.map(t => {
      const active = _v20BuilderDraft.template_id === t.id;
      return `
        <button type="button" onclick="selectV20BuilderTemplate('${esc(t.id)}')" class="p-3 rounded-2xl border-2 text-left transition-all ${active ? 'border-purple-600 ring-2 ring-purple-200 bg-purple-50/50' : 'border-slate-200 bg-white hover:border-purple-300'}">
          <div class="h-10 rounded-xl mb-2" style="background:${t.hero_bg}"></div>
          <div class="font-black text-xs text-slate-900 leading-tight">${esc(t.name)}</div>
          <div class="text-[10px] text-slate-500 mt-0.5">${esc(t.industry)}</div>
        </button>`;
    }).join('');
  }
  renderV20BuilderBlocksEditor();
  renderV20BuilderPreview();
}

function renderV20BuilderBlocksEditor() {
  const blkBox = document.getElementById('v20-builder-blocks');
  if (!blkBox || !_v20BuilderDraft) return;
  const blocks = _v20BuilderDraft.blocks || [];
  blkBox.innerHTML = blocks.map((blk, idx) => {
    const moveBtns = `<div class="flex items-center gap-1"><button type="button" onclick="moveV20BuilderBlock(${idx},-1)" class="px-1.5 py-0.5 rounded bg-white border border-slate-200 text-[10px]">⬆️</button><button type="button" onclick="moveV20BuilderBlock(${idx},1)" class="px-1.5 py-0.5 rounded bg-white border border-slate-200 text-[10px]">⬇️</button><input type="checkbox" ${blk.enabled !== false ? 'checked' : ''} onchange="_v20BuilderDraft.blocks[${idx}].enabled=this.checked; renderV20BuilderPreview();"></div>`;
    if (blk.type === 'marquee') {
      return `<div class="p-3 rounded-xl bg-slate-50 border border-slate-200 space-y-1.5"><div class="flex items-center justify-between"><b class="text-[11px]">✨ Cinta de Texto Animado</b>${moveBtns}</div><input type="text" value="${esc(blk.text || '')}" oninput="_v20BuilderDraft.blocks[${idx}].text=this.value; renderV20BuilderPreview();" class="w-full p-2 rounded-lg border border-slate-200 bg-white text-xs font-semibold"></div>`;
    }
    if (blk.type === 'hero') {
      return `<div class="p-3 rounded-xl bg-slate-50 border border-slate-200 space-y-1.5"><div class="flex items-center justify-between"><b class="text-[11px]">🎨 Portada Principal (Hero)</b>${moveBtns}</div><input type="text" placeholder="Título principal" value="${esc(blk.title || '')}" oninput="_v20BuilderDraft.blocks[${idx}].title=this.value; renderV20BuilderPreview();" class="w-full p-2 rounded-lg border border-slate-200 bg-white text-xs font-bold"><input type="text" placeholder="Subtítulo" value="${esc(blk.subtitle || '')}" oninput="_v20BuilderDraft.blocks[${idx}].subtitle=this.value; renderV20BuilderPreview();" class="w-full p-2 rounded-lg border border-slate-200 bg-white text-xs"></div>`;
    }
    if (blk.type === 'countdown') {
      return `<div class="p-3 rounded-xl bg-rose-50/70 border border-rose-200 space-y-1.5"><div class="flex items-center justify-between"><b class="text-[11px]">⏱️ Temporizador de Oferta</b>${moveBtns}</div><div class="grid grid-cols-3 gap-1.5"><input type="text" value="${esc(blk.title || '')}" oninput="_v20BuilderDraft.blocks[${idx}].title=this.value; renderV20BuilderPreview();" class="col-span-2 p-2 rounded-lg border border-rose-200 bg-white text-xs font-bold"><input type="number" min="5" value="${Number(blk.minutes || 180)}" oninput="_v20BuilderDraft.blocks[${idx}].minutes=Number(this.value||60); renderV20BuilderPreview();" class="p-2 rounded-lg border border-rose-200 bg-white text-xs font-black text-center"></div></div>`;
    }
    if (blk.type === 'banner') {
      return `<div class="p-3 rounded-xl bg-amber-50/70 border border-amber-200 space-y-1.5"><div class="flex items-center justify-between"><b class="text-[11px]">📢 Banner Promocional</b>${moveBtns}</div><input type="text" value="${esc(blk.title || '')}" oninput="_v20BuilderDraft.blocks[${idx}].title=this.value; renderV20BuilderPreview();" class="w-full p-2 rounded-lg border border-amber-200 bg-white text-xs font-bold"><input type="text" value="${esc(blk.subtitle || '')}" oninput="_v20BuilderDraft.blocks[${idx}].subtitle=this.value; renderV20BuilderPreview();" class="w-full p-2 rounded-lg border border-amber-200 bg-white text-xs"></div>`;
    }
    return `<div class="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between"><b class="text-[11px]">🛡️ Barra de Confianza (MP · Correo · Chat · Empaque)</b>${moveBtns}</div>`;
  }).join('');
}

async function saveV20StoreBuilder(publish) {
  if (!_v20BuilderDraft) return;
  try {
    await api('/api/v20/store-builder/save', {
      method: 'POST',
      body: JSON.stringify({
        template_id: _v20BuilderDraft.template_id,
        blocks: _v20BuilderDraft.blocks,
        publish: Boolean(publish)
      })
    });
    showToast(publish ? '🚀 ¡Nuevo diseño publicado en tu Tienda Online sin perder ningún dato!' : '💾 Borrador guardado');
    renderV20StoreBuilder();
  } catch (err) {
    showToast(err.message || 'Error guardando diseño', 'error');
  }
}

async function restoreV20BuilderVersion(versionId) {
  try {
    await api('/api/v20/store-builder/restore', { method: 'POST', body: JSON.stringify({ version_id: versionId }) });
    showToast('↩️ Versión restaurada y publicada');
    renderV20StoreBuilder();
  } catch (err) {
    showToast(err.message || 'No se pudo restaurar la versión', 'error');
  }
}

window.addEventListener('DOMContentLoaded', () => {
  document.getElementById('btn-v20-refresh-hub')?.addEventListener('click', () => renderIntegrationsHubTab());
  document.getElementById('v20-arca-form')?.addEventListener('submit', saveV20ArcaConfig);
  document.getElementById('btn-v20-ml-save')?.addEventListener('click', saveV20MlSafetyStock);
  document.getElementById('btn-v20-builder-draft')?.addEventListener('click', () => saveV20StoreBuilder(false));
  document.getElementById('btn-v20-builder-publish')?.addEventListener('click', () => saveV20StoreBuilder(true));
  document.getElementById('btn-v20-refresh-intel')?.addEventListener('click', () => renderV20IntelligenceTab());
  document.getElementById('btn-v20-auto-po')?.addEventListener('click', createSuggestedPurchaseOrderFromIntel);
  document.getElementById('v20-assistant-form')?.addEventListener('submit', askV20Assistant);
  document.getElementById('v20-supplier-form')?.addEventListener('submit', createV20Supplier);
});
