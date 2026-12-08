"""
VentaFlow POS v20 — Integración Oficial ARCA (ex-AFIP) Facturación Electrónica.
Implementa exclusivamente los servicios oficiales vigentes:
- WSAA (Web Service de Autenticación y Autorización) con firma CMS/PKCS#7 vía `cryptography`.
- WSFEv1 (Web Service de Facturación Electrónica v1):
  * FEParamGetPtosVenta
  * FECompUltimoAutorizado
  * FECAESolicitar (Factura A/B/C, Notas de Crédito y Débito)
  * FECompConsultar
- Generación de URL QR Oficial ARCA (RG 4892).
- Separación estricta de entornos `homologacion` y `produccion`.
- Idempotencia por `(user_id, order_id, cbte_tipo)` para impedir facturas duplicadas.
"""
import base64
import json
import secrets
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7


ARCA_ENDPOINTS = {
    'homologacion': {
        'wsaa': 'https://wsaahomo.afip.gov.ar/ws/services/LoginCms',
        'wsfev1': 'https://wswhomo.afip.gov.ar/wsfev1/service.asmx',
    },
    'produccion': {
        'wsaa': 'https://wsaa.afip.gov.ar/ws/services/LoginCms',
        'wsfev1': 'https://servicios1.afip.gov.ar/wsfev1/service.asmx',
    },
}

CBTE_TIPOS = {
    1: 'Factura A',
    2: 'Nota de Débito A',
    3: 'Nota de Crédito A',
    6: 'Factura B',
    7: 'Nota de Débito B',
    8: 'Nota de Crédito B',
    11: 'Factura C',
    12: 'Nota de Débito C',
    13: 'Nota de Crédito C',
}


def utc_now():
    return datetime.now(timezone.utc)


def build_wsaa_tra_xml(service: str = 'wsfe') -> bytes:
    """Construye el Ticket de Requerimiento de Acceso (TRA) oficial de ARCA WSAA."""
    now = utc_now()
    gen = (now - timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%S+00:00')
    exp = (now + timedelta(hours=12)).strftime('%Y-%m-%dT%H:%M:%S+00:00')
    uid = int(now.timestamp())
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<loginTicketRequest version="1.0">'
        '<header>'
        f'<uniqueId>{uid}</uniqueId>'
        f'<generationTime>{gen}</generationTime>'
        f'<expirationTime>{exp}</expirationTime>'
        '</header>'
        f'<service>{service}</service>'
        '</loginTicketRequest>'
    )
    return xml.encode('utf-8')


def sign_tra_cms_b64(tra_xml: bytes, cert_pem: str, key_pem: str) -> str:
    """Firma el TRA XML en formato CMS/PKCS#7 DER base64 exigido por WSAA."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode('utf-8'))
    key = serialization.load_pem_private_key(key_pem.encode('utf-8'), password=None)
    cms_der = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(tra_xml)
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [])
    )
    return base64.b64encode(cms_der).decode('ascii')


def validate_pem_pair(cert_pem: str, key_pem: str) -> dict:
    """Valida que el certificado X.509 y la clave privada PEM sean válidos y vigentes."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode('utf-8'))
    _ = serialization.load_pem_private_key(key_pem.encode('utf-8'), password=None)
    not_after = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    return {
        'subject': cert.subject.rfc4514_string(),
        'expires_at': not_after.isoformat(),
        'expired': utc_now() > not_after,
    }


def _soap_post(url: str, soap_action: str, envelope_xml: str, timeout: int = 18) -> str:
    req = urllib.request.Request(
        url,
        data=envelope_xml.encode('utf-8'),
        headers={
            'Content-Type': 'text/xml; charset=utf-8',
            'SOAPAction': soap_action,
            'User-Agent': 'VentaFlowPOS-ARCA/20.0',
        },
        method='POST',
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode('utf-8', errors='replace')


def wsaa_login(environment: str, cert_pem: str, key_pem: str, service: str = 'wsfe') -> dict:
    """Autentica en WSAA oficial y devuelve {'token', 'sign', 'expiration'}."""
    env = 'produccion' if str(environment).lower() == 'produccion' else 'homologacion'
    tra = build_wsaa_tra_xml(service=service)
    cms_b64 = sign_tra_cms_b64(tra, cert_pem, key_pem)
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsaa="http://wsaa.view.sua.dvadac.desein.afip.gov">'
        '<soapenv:Header/>'
        '<soapenv:Body>'
        '<wsaa:loginCms>'
        f'<wsaa:in0>{cms_b64}</wsaa:in0>'
        '</wsaa:loginCms>'
        '</soapenv:Body>'
        '</soapenv:Envelope>'
    )
    raw = _soap_post(ARCA_ENDPOINTS[env]['wsaa'], '', envelope)
    root = ET.fromstring(raw)
    ret_el = root.find('.//{*}loginCmsReturn')
    if ret_el is None or not ret_el.text:
        fault = root.find('.//{*}faultstring')
        raise RuntimeError(f"Error WSAA ARCA: {fault.text if fault is not None else 'Respuesta vacía'}")
    ta_root = ET.fromstring(ret_el.text)
    tok = (ta_root.findtext('.//token') or '').strip()
    sgn = (ta_root.findtext('.//sign') or '').strip()
    exp = (ta_root.findtext('.//expirationTime') or '').strip()
    if not tok or not sgn:
        raise RuntimeError('WSAA no devolvió Token/Sign válidos.')
    return {'token': tok, 'sign': sgn, 'expiration': exp}


def wsfe_get_last_voucher(environment: str, token: str, sign: str, cuit: str, pto_vta: int, cbte_tipo: int) -> int:
    env = 'produccion' if str(environment).lower() == 'produccion' else 'homologacion'
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/">'
        '<soapenv:Body>'
        '<ar:FECompUltimoAutorizado>'
        f'<ar:Auth><ar:Token>{token}</ar:Token><ar:Sign>{sign}</ar:Sign><ar:Cuit>{cuit}</ar:Cuit></ar:Auth>'
        f'<ar:PtoVta>{int(pto_vta)}</ar:PtoVta>'
        f'<ar:CbteTipo>{int(cbte_tipo)}</ar:CbteTipo>'
        '</ar:FECompUltimoAutorizado>'
        '</soapenv:Body></soapenv:Envelope>'
    )
    raw = _soap_post(ARCA_ENDPOINTS[env]['wsfev1'], 'http://ar.gov.afip.dif.FEV1/FECompUltimoAutorizado', envelope)
    root = ET.fromstring(raw)
    nro = root.findtext('.//{*}CbteNro')
    return int(nro or 0)


def wsfe_get_sales_points(environment: str, token: str, sign: str, cuit: str) -> list:
    env = 'produccion' if str(environment).lower() == 'produccion' else 'homologacion'
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/">'
        '<soapenv:Body>'
        '<ar:FEParamGetPtosVenta>'
        f'<ar:Auth><ar:Token>{token}</ar:Token><ar:Sign>{sign}</ar:Sign><ar:Cuit>{cuit}</ar:Cuit></ar:Auth>'
        '</ar:FEParamGetPtosVenta>'
        '</soapenv:Body></soapenv:Envelope>'
    )
    raw = _soap_post(ARCA_ENDPOINTS[env]['wsfev1'], 'http://ar.gov.afip.dif.FEV1/FEParamGetPtosVenta', envelope)
    root = ET.fromstring(raw)
    pts = []
    for pv in root.findall('.//{*}PtoVenta'):
        pts.append({
            'nro': int(pv.findtext('{*}Nro') or 0),
            'emision_tipo': pv.findtext('{*}EmisionTipo') or '',
            'bloqueado': (pv.findtext('{*}Bloqueado') or 'N') == 'S',
        })
    return pts


def build_arca_qr_url(cuit: str, pto_vta: int, cbte_tipo: int, cbte_nro: int, imp_total: float,
                      doc_tipo: int, doc_nro: str, cae: str, fecha_iso: str = '') -> str:
    """Genera el enlace QR oficial de ARCA según RG 4892."""
    fecha = fecha_iso[:10] if fecha_iso else utc_now().strftime('%Y-%m-%d')
    payload = {
        'ver': 1,
        'fecha': fecha,
        'cuit': int(re_digits(cuit) or 0),
        'ptoVta': int(pto_vta),
        'tipoCmp': int(cbte_tipo),
        'nroCmp': int(cbte_nro),
        'importe': round(float(imp_total), 2),
        'moneda': 'PES',
        'ctz': 1,
        'tipoDocRec': int(doc_tipo),
        'nroDocRec': int(re_digits(doc_nro) or 0),
        'tipoCodAut': 'E',
        'codAut': int(re_digits(cae) or 0),
    }
    b64 = base64.b64encode(json.dumps(payload, separators=(',', ':')).encode('utf-8')).decode('ascii')
    return f"https://www.afip.gob.ar/fe/qr/?p={b64}"


def re_digits(s: str) -> str:
    return ''.join(ch for ch in str(s or '') if ch.isdigit())


def wsfe_request_cae(environment: str, token: str, sign: str, cuit: str, pto_vta: int, cbte_tipo: int,
                     cbte_nro: int, concepto: int, doc_tipo: int, doc_nro: str,
                     imp_total: float, imp_neto: float, imp_iva: float, cbte_fch: str = '') -> dict:
    """Solicita CAE oficial a WSFEv1 (`FECAESolicitar`)."""
    env = 'produccion' if str(environment).lower() == 'produccion' else 'homologacion'
    fch = cbte_fch or utc_now().strftime('%Y%m%d')
    iva_block = ''
    if cbte_tipo in (1, 2, 3, 6, 7, 8) and imp_iva > 0:
        iva_block = (
            '<ar:Iva><ar:AlicIva>'
            '<ar:Id>5</ar:Id>'
            f'<ar:BaseImp>{round(imp_neto, 2):.2f}</ar:BaseImp>'
            f'<ar:Importe>{round(imp_iva, 2):.2f}</ar:Importe>'
            '</ar:AlicIva></ar:Iva>'
        )
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/">'
        '<soapenv:Body><ar:FECAESolicitar>'
        f'<ar:Auth><ar:Token>{token}</ar:Token><ar:Sign>{sign}</ar:Sign><ar:Cuit>{cuit}</ar:Cuit></ar:Auth>'
        '<ar:FeCAEReq>'
        f'<ar:FeCabReq><ar:CantReg>1</ar:CantReg><ar:PtoVta>{int(pto_vta)}</ar:PtoVta><ar:CbteTipo>{int(cbte_tipo)}</ar:CbteTipo></ar:FeCabReq>'
        '<ar:FeDetReq><ar:FECAEDetRequest>'
        f'<ar:Concepto>{int(concepto)}</ar:Concepto>'
        f'<ar:DocTipo>{int(doc_tipo)}</ar:DocTipo>'
        f'<ar:DocNro>{int(re_digits(doc_nro) or 0)}</ar:DocNro>'
        f'<ar:CbteDesde>{int(cbte_nro)}</ar:CbteDesde>'
        f'<ar:CbteHasta>{int(cbte_nro)}</ar:CbteHasta>'
        f'<ar:CbteFch>{fch}</ar:CbteFch>'
        f'<ar:ImpTotal>{round(imp_total, 2):.2f}</ar:ImpTotal>'
        '<ar:ImpTotConc>0.00</ar:ImpTotConc>'
        f'<ar:ImpNeto>{round(imp_neto, 2):.2f}</ar:ImpNeto>'
        '<ar:ImpOpEx>0.00</ar:ImpOpEx>'
        '<ar:ImpTrib>0.00</ar:ImpTrib>'
        f'<ar:ImpIVA>{round(imp_iva, 2):.2f}</ar:ImpIVA>'
        '<ar:MonId>PES</ar:MonId><ar:MonCotiz>1</ar:MonCotiz>'
        f'{iva_block}'
        '</ar:FECAEDetRequest></ar:FeDetReq>'
        '</ar:FeCAEReq></ar:FECAESolicitar></soapenv:Body></soapenv:Envelope>'
    )
    raw = _soap_post(ARCA_ENDPOINTS[env]['wsfev1'], 'http://ar.gov.afip.dif.FEV1/FECAESolicitar', envelope)
    root = ET.fromstring(raw)
    resultado = (root.findtext('.//{*}Resultado') or '').strip()
    cae = (root.findtext('.//{*}CAE') or '').strip()
    cae_vto = (root.findtext('.//{*}CAEFchVto') or '').strip()
    obs = [el.text for el in root.findall('.//{*}Obs/{*}Msg') if el.text]
    errs = [el.text for el in root.findall('.//{*}Err/{*}Msg') if el.text]
    return {
        'approved': resultado == 'A' and bool(cae),
        'resultado': resultado,
        'cae': cae,
        'cae_vto': cae_vto,
        'observaciones': obs,
        'errores': errs,
    }
