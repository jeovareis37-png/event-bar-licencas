# Event Bar - Servidor de Licencas (stdlib only)
# Roda na nuvem (Render). Guarda chaves, testes, ativacoes, precos, cobrancas e atualizacoes.
import json, os, re, secrets, sqlite3, time, hashlib, base64
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

DATA = os.environ.get('LIC_DATA', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dados'))
os.makedirs(DATA, exist_ok=True)
DB = os.path.join(DATA, 'licencas.db')
ADMIN_TOKEN = os.environ.get('LIC_ADMIN_TOKEN', '')
PORT = int(os.environ.get('PORT', '8600'))
TRIAL_DAYS = 7
PLANS = {'mensal': 1, 'bimestral': 2, 'anual': 12}
UP_DIR = os.path.join(DATA, 'updates'); os.makedirs(UP_DIR, exist_ok=True)

def now(): return datetime.now()
def iso(d): return d.strftime('%Y-%m-%dT%H:%M:%S')
def today(): return datetime.now().strftime('%Y-%m-%d')

DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
if DATABASE_URL:
    import psycopg2
    import psycopg2.extras

class _PGConn:
    def __init__(self, conn):
        self._c = conn
    def execute(self, sql, params=()):
        cur = self._c.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute(sql.replace('?', '%s'), tuple(params))
        return cur
    def commit(self): self._c.commit()
    def close(self): self._c.close()

def db():
    if DATABASE_URL:
        return _PGConn(psycopg2.connect(DATABASE_URL, connect_timeout=15))
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.execute('PRAGMA journal_mode=WAL')
    return c

SCHEMA_SQL = [
    "CREATE TABLE IF NOT EXISTS keys(code TEXT PRIMARY KEY,buyer TEXT,plan TEXT,pcs INTEGER,created_at TEXT,valid_until TEXT,updates_until TEXT,blocked INTEGER DEFAULT 0,note TEXT DEFAULT '')",
    "CREATE TABLE IF NOT EXISTS activations(code TEXT,machine_id TEXT,activated_at TEXT,last_seen TEXT,PRIMARY KEY(code,machine_id))",
    "CREATE TABLE IF NOT EXISTS trials(machine_id TEXT PRIMARY KEY,started_at TEXT,name TEXT DEFAULT '')",
    "CREATE TABLE IF NOT EXISTS prices(plan TEXT,pcs INTEGER,price INTEGER,PRIMARY KEY(plan,pcs))",
    "CREATE TABLE IF NOT EXISTS charges(txid TEXT PRIMARY KEY,code TEXT,machine_id TEXT,plan TEXT,pcs INTEGER,amount INTEGER,status TEXT,created_at TEXT,paid_at TEXT,buyer TEXT DEFAULT '')",
    "CREATE TABLE IF NOT EXISTS updates(version TEXT PRIMARY KEY,filename TEXT,notes TEXT,uploaded_at TEXT)",
    "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT)",
]

def schema():
    c = db()
    for s in SCHEMA_SQL:
        c.execute(s)
    c.commit(); c.close()
    try:
        c2 = db()
        if DATABASE_URL:
            c2.execute("ALTER TABLE trials ADD COLUMN IF NOT EXISTS name TEXT DEFAULT ''")
        else:
            c2.execute("ALTER TABLE trials ADD COLUMN name TEXT DEFAULT ''")
        c2.commit(); c2.close()
    except Exception:
        pass

def get_meta(k, d=''):
    c = db(); r = c.execute('SELECT v FROM meta WHERE k=?', (k,)).fetchone(); c.close()
    return r['v'] if r else d
def set_meta(k, v):
    c = db(); c.execute('INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', (k, v)); c.commit(); c.close()

# ---- Efí (Pix automático) ----
EFI_ID = os.environ.get('EFI_CLIENT_ID', '').strip()
EFI_SECRET = os.environ.get('EFI_CLIENT_SECRET', '').strip()
EFI_KEY = os.environ.get('EFI_PIX_KEY', '').strip()
EFI_BASE = 'https://pix-h.api.efipay.com.br' if os.environ.get('EFI_ENV', '').strip() == 'sandbox' else 'https://pix.api.efipay.com.br'
EFI_WEBHOOK_URL = os.environ.get('EFI_WEBHOOK_URL', '').strip()  # ex: https://event-bar-licencas.onrender.com/api/efi/webhook
EFI_CERT_B64 = os.environ.get('EFI_CERT_B64', '').strip()
_efi_token = {'v': '', 'exp': 0}

def efi_configured():
    return bool(EFI_ID and EFI_SECRET and EFI_KEY and EFI_CERT_B64 and EFI_WEBHOOK_URL)

def _efi_cert_path():
    p = os.path.join(DATA, 'efi-cert.pem')
    if EFI_CERT_B64:
        try:
            data = base64.b64decode(EFI_CERT_B64)
            if not os.path.exists(p) or open(p, 'rb').read() != data:
                open(p, 'wb').write(data)
        except Exception:
            pass
    return p

def _efi_conn():
    import http.client, ssl
    ctx = ssl.create_default_context()
    ctx.load_cert_chain(_efi_cert_path())
    host = EFI_BASE.replace('https://', '')
    return http.client.HTTPSConnection(host, 443, context=ctx, timeout=30)

def _efi_req(method, path, body=None, token=True):
    conn = _efi_conn()
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + efi_get_token()
    b = json.dumps(body).encode() if body is not None else None
    conn.request(method, path, b, headers)
    r = conn.getresponse(); raw = r.read()
    conn.close()
    try: return r.status, json.loads(raw or b'{}')
    except Exception: return r.status, {}

def efi_get_token():
    if _efi_token['v'] and time.time() < _efi_token['exp'] - 60:
        return _efi_token['v']
    conn = _efi_conn()
    auth = base64.b64encode(('%s:%s' % (EFI_ID, EFI_SECRET)).encode()).decode()
    body = json.dumps({'grant_type': 'client_credentials'}).encode()
    conn.request('POST', '/oauth/token', body, {'Content-Type': 'application/json', 'Authorization': 'Basic ' + auth})
    r = conn.getresponse(); raw = r.read(); conn.close()
    d = json.loads(raw or b'{}')
    if r.status != 200 or 'access_token' not in d:
        raise Exception('Efí recusou o acesso (%s). Confira Client_Id, Client_Secret e certificado.' % r.status)
    _efi_token['v'] = d['access_token']; _efi_token['exp'] = time.time() + int(d.get('expires_in', 3600))
    return _efi_token['v']

def efi_new_txid():
    return 'EB' + secrets.token_hex(12).upper()  # 26 chars, regra da Efí: 26-35 letras/números

def efi_create_charge(txid, cents):
    st, d = _efi_req('PUT', '/v2/cob/' + txid, {
        'calendario': {'expiracao': 3600},
        'valor': {'original': '%.2f' % (cents / 100.0)},
        'chave': EFI_KEY,
        'solicitacaoPagador': 'Event Bar - licenca'})
    if st not in (200, 201) or 'loc' not in d:
        raise Exception('Efí não criou a cobrança (%s): %s' % (st, str(d)[:200]))
    st2, q = _efi_req('GET', '/v2/loc/%s/qrcode' % d['loc']['id'])
    if st2 != 200 or 'qrcode' not in q:
        raise Exception('Efí não devolveu o QR Code (%s).' % st2)
    return q.get('qrcode', ''), q.get('imagemQrcode', '')

def efi_check_paid(txid, cents):
    st, d = _efi_req('GET', '/v2/cob/' + txid)
    if st != 200: return False
    if d.get('status') != 'CONCLUIDA': return False
    try: return abs(float(d['valor']['original']) - cents / 100.0) < 0.01
    except Exception: return True

def efi_register_webhook():
    st, d = _efi_req('PUT', '/v2/webhook/' + EFI_KEY, {'webhookUrl': EFI_WEBHOOK_URL})
    return st in (200, 201), '%s %s' % (st, str(d)[:200])

def efi_mark_paid(txid):
    c = db(); r = c.execute('SELECT * FROM charges WHERE txid=?', (txid,)).fetchone()
    done = False
    if r and r['status'] != 'pago':
        c.execute("UPDATE charges SET status='pago',paid_at=? WHERE txid=?", (iso(now()), txid))
        if not r['code']:
            code = new_code()
            vu = '' if r['plan'] == 'vitalicio' else iso(add_months(now(), PLANS[r['plan']]))[:10]
            uu = iso(add_months(now(), 12))[:10] if r['plan'] == 'vitalicio' else vu
            c.execute('INSERT INTO keys(code,buyer,plan,pcs,created_at,valid_until,updates_until,note) VALUES(?,?,?,?,?,?,?,?)',
                      (code, r['buyer'] or 'Compra pelo programa', r['plan'], r['pcs'], iso(now()), vu, uu, 'txid ' + txid))
            c.execute('INSERT INTO activations(code,machine_id,activated_at,last_seen) VALUES(?,?,?,?)', (code, r['machine_id'], iso(now()), iso(now())))
            c.execute('UPDATE charges SET code=? WHERE txid=?', (code, txid))
        else:
            k = c.execute('SELECT * FROM keys WHERE code=?', (r['code'],)).fetchone()
            if k and r['plan'] in PLANS:
                base = datetime.strptime(k['valid_until'], '%Y-%m-%d') if k['valid_until'] and k['valid_until'] >= today() else now()
                nv = iso(add_months(base, PLANS[r['plan']]))[:10]
                c.execute('UPDATE keys SET valid_until=?,updates_until=? WHERE code=?', (nv, nv, r['code']))
        c.commit(); done = True
    c.close(); return done

def new_code():
    raw = secrets.token_hex(6).upper()
    return 'EVB-%s-%s-%s' % (raw[0:4], raw[4:8], raw[8:12])

def add_months(d, months):
    m = d.month - 1 + months; y = d.year + m // 12; m = m % 12 + 1
    import calendar
    day = min(d.day, calendar.monthrange(y, m)[1])
    return d.replace(year=y, month=m, day=day)

def key_view(c, r):
    acts = c.execute('SELECT machine_id,last_seen FROM activations WHERE code=?', (r['code'],)).fetchall()
    vu = r['valid_until']
    days = None
    if vu:
        days = (datetime.strptime(vu, '%Y-%m-%d') - datetime.strptime(today(), '%Y-%m-%d')).days
    return {'code': r['code'], 'buyer': r['buyer'], 'plan': r['plan'], 'pcs': r['pcs'],
            'created_at': r['created_at'], 'valid_until': vu, 'updates_until': r['updates_until'],
            'blocked': bool(r['blocked']), 'note': r['note'], 'days_left': days,
            'machines': len(acts), 'overuse': len(acts) > r['pcs'],
            'last_seen': max([a['last_seen'] for a in acts], default='')}

def key_status(c, code, machine):
    r = c.execute('SELECT * FROM keys WHERE code=?', (code,)).fetchone()
    if not r: return {'ok': False, 'error': 'Chave não encontrada. Confira e tente de novo.'}
    if r['blocked']: return {'ok': False, 'blocked': True, 'error': 'Esta chave foi bloqueada. Fale com o suporte.'}
    act = c.execute('SELECT 1 FROM activations WHERE code=? AND machine_id=?', (code, machine)).fetchone()
    if not act: return {'ok': False, 'error': 'Esta chave não está ativada neste computador.'}
    c.execute('UPDATE activations SET last_seen=? WHERE code=? AND machine_id=?', (iso(now()), code, machine)); c.commit()
    out = {'ok': True, 'plan': r['plan'], 'valid_until': r['valid_until'], 'updates_until': r['updates_until'], 'blocked': False}
    if r['valid_until']:
        out['days_left'] = (datetime.strptime(r['valid_until'], '%Y-%m-%d') - datetime.strptime(today(), '%Y-%m-%d')).days
    return out

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code); self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(b))); self.send_header('Access-Control-Allow-Origin', '*'); self.end_headers()
        self.wfile.write(b)
    def _body(self):
        n = int(self.headers.get('Content-Length') or 0)
        try: return json.loads(self.rfile.read(n) or b'{}')
        except Exception: return {}
    def _admin(self):
        return ADMIN_TOKEN and self.headers.get('Authorization') == 'Bearer ' + ADMIN_TOKEN
    def do_OPTIONS(self):
        self.send_response(204); self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type,Authorization'); self.send_header('Access-Control-Allow-Methods', 'GET,POST'); self.end_headers()
    def do_GET(self):
        p = urlparse(self.path)
        if p.path == '/health': return self._json(200, {'ok': True, 'service': 'event-bar-licencas', 'time': iso(now())})
        if p.path == '/api/update/latest':
            q = parse_qs(p.query); ver = (q.get('version') or [''])[0]
            c = db(); r = c.execute('SELECT * FROM updates ORDER BY uploaded_at DESC LIMIT 1').fetchone(); c.close()
            if r and r['version'] != ver:
                return self._json(200, {'update': True, 'version': r['version'], 'notes': r['notes'], 'url': '/api/update/download/' + r['filename']})
            return self._json(200, {'update': False})
        if p.path.startswith('/api/update/download/'):
            fn = os.path.basename(p.path.rsplit('/', 1)[1]); fp = os.path.join(UP_DIR, fn)
            if not os.path.exists(fp): return self._json(404, {'error': 'não encontrado'})
            self.send_response(200); self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Length', str(os.path.getsize(fp))); self.end_headers()
            with open(fp, 'rb') as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk: break
                    self.wfile.write(chunk)
            return
        if p.path == '/api/prices':
            c = db(); rows = c.execute('SELECT * FROM prices').fetchall(); c.close()
            return self._json(200, {'prices': [{'plan': r['plan'], 'pcs': r['pcs'], 'price': r['price']} for r in rows]})
        if p.path == '/api/admin/keys' and self._admin():
            c = db(); rows = c.execute('SELECT * FROM keys ORDER BY created_at DESC').fetchall()
            out = [key_view(c, r) for r in rows]; c.close()
            return self._json(200, {'keys': out})
        if p.path == '/api/admin/trials' and self._admin():
            c = db(); rows = c.execute('SELECT * FROM trials ORDER BY started_at DESC').fetchall(); c.close()
            out = []
            for r in rows:
                try: used = (datetime.strptime(today(), '%Y-%m-%d') - datetime.strptime(r['started_at'], '%Y-%m-%d')).days
                except Exception: used = 0
                out.append({'name': r['name'] or '', 'started_at': r['started_at'], 'days_left': max(0, TRIAL_DAYS - used)})
            return self._json(200, {'trials': out})
        if p.path == '/api/admin/backup' and self._admin():
            c = db()
            out = {'keys': [dict(r) for r in c.execute('SELECT * FROM keys').fetchall()],
                   'prices': [dict(r) for r in c.execute('SELECT * FROM prices').fetchall()]}
            c.close(); return self._json(200, out)
        if p.path == '/api/admin/prices' and self._admin():
            c = db(); rows = c.execute('SELECT * FROM prices').fetchall(); c.close()
            return self._json(200, {'prices': [{'plan': r['plan'], 'pcs': r['pcs'], 'price': r['price']} for r in rows]})
        return self._json(404, {'error': 'rota não encontrada'})
    def do_POST(self):
        p = urlparse(self.path); b = self._body()
        if p.path == '/api/trial':
            m = re.sub(r'[^a-f0-9]', '', str(b.get('machine_id', '')).lower())[:64]
            if not m: return self._json(400, {'error': 'máquina inválida'})
            c = db(); r = c.execute('SELECT started_at FROM trials WHERE machine_id=?', (m,)).fetchone()
            nm = str(b.get('name', '')).strip()[:80]
            if not r:
                c.execute('INSERT INTO trials(machine_id,started_at,name) VALUES(?,?,?)', (m, today(), nm)); c.commit()
                start = today()
            else:
                start = r['started_at']
                if nm: c.execute('UPDATE trials SET name=? WHERE machine_id=?', (nm, m)); c.commit()
            c.close()
            used = (datetime.strptime(today(), '%Y-%m-%d') - datetime.strptime(start, '%Y-%m-%d')).days
            return self._json(200, {'ok': True, 'started_at': start, 'days_left': max(0, TRIAL_DAYS - used)})
        if p.path == '/api/activate':
            code = str(b.get('code', '')).strip().upper(); m = re.sub(r'[^a-f0-9]', '', str(b.get('machine_id', '')).lower())[:64]
            if not code or not m: return self._json(400, {'error': 'Confira a chave digitada.'})
            c = db(); r = c.execute('SELECT * FROM keys WHERE code=?', (code,)).fetchone()
            if not r: c.close(); return self._json(404, {'error': 'Chave não encontrada. Confira e tente de novo.'})
            if r['blocked']: c.close(); return self._json(403, {'error': 'Esta chave foi bloqueada. Fale com o suporte.'})
            have = c.execute('SELECT COUNT(*) n FROM activations WHERE code=?', (code,)).fetchone()['n']
            mine = c.execute('SELECT 1 FROM activations WHERE code=? AND machine_id=?', (code, m)).fetchone()
            if not mine and have >= r['pcs']:
                c.close(); return self._json(403, {'error': 'Esta chave já está em uso em outro computador.'})
            if not mine:
                c.execute('INSERT INTO activations(code,machine_id,activated_at,last_seen) VALUES(?,?,?,?)', (code, m, iso(now()), iso(now())))
                if r['plan'] == 'vitalicio':
                    c.execute("UPDATE keys SET updates_until=? WHERE code=? AND (updates_until IS NULL OR updates_until='')", (iso(add_months(now(), 12))[:10], code))
                c.commit()
            st = key_status(c, code, m); c.close()
            return self._json(200, st)
        if p.path == '/api/status':
            code = str(b.get('code', '')).strip().upper(); m = re.sub(r'[^a-f0-9]', '', str(b.get('machine_id', '')).lower())[:64]
            c = db(); st = key_status(c, code, m); c.close()
            return self._json(200, st)
        if p.path == '/api/buy/start':
            plan = str(b.get('plan', '')).strip(); pcs = int(b.get('pcs') or 1)
            m = re.sub(r'[^a-f0-9]', '', str(b.get('machine_id', '')).lower())[:64]
            buyer = str(b.get('buyer', '')).strip()[:80]
            if plan not in list(PLANS) + ['vitalicio']: return self._json(400, {'error': 'Escolha o plano.'})
            if pcs < 1 or pcs > 50 or not m: return self._json(400, {'error': 'Confira os dados da compra.'})
            c = db(); pr = c.execute('SELECT price FROM prices WHERE plan=? AND pcs=?', (plan, pcs)).fetchone()
            if not pr: c.close(); return self._json(400, {'error': 'Preço deste plano ainda não definido. Fale com o suporte.'})
            txid = efi_new_txid()
            c.execute('INSERT INTO charges(txid,code,machine_id,plan,pcs,amount,status,created_at,buyer) VALUES(?,?,?,?,?,?,?,?,?)',
                      (txid, '', m, plan, pcs, pr['price'], 'pendente', iso(now()), buyer))
            c.commit(); c.close()
            resp = {'txid': txid, 'amount': pr['price'], 'status': 'pendente',
                    'message': 'Cobrança criada. O QR Code do Pix aparecerá aqui quando o Pix automático estiver ligado.'}
            if get_meta('efi_ready') == '1' and efi_configured():
                try:
                    copia, img = efi_create_charge(txid, pr['price'])
                    resp.update(pix_code=copia, pix_qr=img, message='Pague com o Pix abaixo.')
                except Exception as e:
                    resp['message'] = 'Não consegui gerar o QR agora. Tente de novo em instantes. (%s)' % str(e)[:60]
            return self._json(200, resp)
        if p.path == '/api/renew/start':
            code = str(b.get('code', '')).strip().upper(); plan = str(b.get('plan', '')).strip()
            m = re.sub(r'[^a-f0-9]', '', str(b.get('machine_id', '')).lower())[:64]
            if plan not in PLANS: return self._json(400, {'error': 'Escolha o plano.'})
            c = db(); r = c.execute('SELECT * FROM keys WHERE code=?', (code,)).fetchone()
            if not r: c.close(); return self._json(404, {'error': 'Chave não encontrada.'})
            pr = c.execute('SELECT price FROM prices WHERE plan=? AND pcs=?', (plan, r['pcs'])).fetchone()
            if not pr: c.close(); return self._json(400, {'error': 'Preço deste plano ainda não definido. Fale com o suporte.'})
            txid = efi_new_txid()
            c.execute('INSERT INTO charges(txid,code,machine_id,plan,pcs,amount,status,created_at) VALUES(?,?,?,?,?,?,?,?)',
                      (txid, code, m, plan, r['pcs'], pr['price'], 'pendente', iso(now())))
            c.commit(); c.close()
            resp = {'txid': txid, 'amount': pr['price'], 'status': 'pendente',
                    'message': 'Cobrança criada. O QR Code do Pix aparecerá aqui quando o Pix automático estiver ligado.'}
            if get_meta('efi_ready') == '1' and efi_configured():
                try:
                    copia, img = efi_create_charge(txid, pr['price'])
                    resp.update(pix_code=copia, pix_qr=img, message='Pague com o Pix abaixo.')
                except Exception as e:
                    resp['message'] = 'Não consegui gerar o QR agora. Tente de novo em instantes. (%s)' % str(e)[:60]
            return self._json(200, resp)
        if p.path == '/api/renew/check':
            txid = str(b.get('txid', '')).strip()
            c = db(); r = c.execute('SELECT * FROM charges WHERE txid=?', (txid,)).fetchone()
            if not r: c.close(); return self._json(404, {'error': 'Cobrança não encontrada.'})
            out = {'paid': r['status'] == 'pago'}
            if out:
                k = c.execute('SELECT valid_until,updates_until,plan FROM keys WHERE code=?', (r['code'],)).fetchone()
                if k:
                    out['valid_until'] = k['valid_until']; out['updates_until'] = k['updates_until']; out['plan'] = k['plan']
                out['code'] = r['code']
            c.close(); return self._json(200, out)
        if p.path == '/api/efi/webhook':
            # Efí chama aqui quando o Pix cai (formato {"pix":[{"txid":...}]}). Marca pago e estende a validade.
            txids = []
            if isinstance(b.get('pix'), list):
                txids = [str(x.get('txid', '')).strip() for x in b['pix'] if isinstance(x, dict)]
            elif b.get('txid'):
                txids = [str(b.get('txid')).strip()]
            for tx in txids:
                if not tx: continue
                if get_meta('efi_ready') == '1' and efi_configured():
                    try:
                        c0 = db(); rr = c0.execute('SELECT amount FROM charges WHERE txid=?', (tx,)).fetchone(); c0.close()
                        if not rr or not efi_check_paid(tx, rr['amount']): continue
                    except Exception:
                        continue
                efi_mark_paid(tx)
            return self._json(200, {'ok': True})
        if p.path == '/api/admin/efi/status' and self._admin():
            return self._json(200, {'configured': efi_configured(), 'ready': get_meta('efi_ready') == '1',
                                    'env': os.environ.get('EFI_ENV', '').strip() or 'producao',
                                    'key_suffix': EFI_KEY[-4:] if EFI_KEY else ''})
        if p.path == '/api/admin/efi/setup' and self._admin():
            if not efi_configured():
                return self._json(400, {'error': 'Faltam credenciais da Efí no servidor (Client_Id, Client_Secret, chave Pix, certificado).'})
            try:
                efi_get_token()
            except Exception as e:
                return self._json(400, {'error': str(e)[:150]})
            ok, det = efi_register_webhook()
            if not ok:
                return self._json(400, {'error': 'A Efí não aceitou o aviso de pagamento (webhook): ' + det[:120]})
            set_meta('efi_ready', '1')
            return self._json(200, {'ok': True, 'ready': True})
        if p.path == '/api/admin/efi/off' and self._admin():
            set_meta('efi_ready', '0')
            return self._json(200, {'ok': True, 'ready': False})
        if p.path == '/api/admin/key' and self._admin():
            buyer = str(b.get('buyer', '')).strip()[:80]; plan = str(b.get('plan', '')).strip()
            pcs = int(b.get('pcs') or 1)
            if not buyer: return self._json(400, {'error': 'Digite o nome do comprador.'})
            if plan not in list(PLANS) + ['vitalicio']: return self._json(400, {'error': 'Escolha o plano.'})
            if pcs < 1 or pcs > 50: return self._json(400, {'error': 'Número de computadores inválido.'})
            code = new_code()
            vu = '' if plan == 'vitalicio' else iso(add_months(now(), PLANS[plan]))[:10]
            uu = iso(add_months(now(), 12))[:10] if plan == 'vitalicio' else vu
            c = db(); c.execute('INSERT INTO keys(code,buyer,plan,pcs,created_at,valid_until,updates_until) VALUES(?,?,?,?,?,?,?)',
                                (code, buyer, plan, pcs, iso(now()), vu, uu)); c.commit(); c.close()
            return self._json(200, {'ok': True, 'code': code, 'valid_until': vu})
        if p.path == '/api/admin/block' and self._admin():
            code = str(b.get('code', '')).strip().upper(); blocked = 1 if b.get('blocked', True) else 0
            c = db(); c.execute('UPDATE keys SET blocked=? WHERE code=?', (blocked, code)); c.commit(); c.close()
            return self._json(200, {'ok': True})
        if p.path == '/api/admin/prices' and self._admin():
            rows = b.get('prices') or []
            c = db()
            for r in rows:
                if r.get('plan') in list(PLANS) + ['vitalicio']:
                    if int(r.get('price') or 0) <= 0:
                        c.execute('DELETE FROM prices WHERE plan=? AND pcs=?', (r['plan'], int(r.get('pcs') or 1)))
                    else:
                        c.execute('INSERT INTO prices(plan,pcs,price) VALUES(?,?,?) ON CONFLICT(plan,pcs) DO UPDATE SET price=excluded.price',
                                  (r['plan'], int(r.get('pcs') or 1), int(r.get('price') or 0)))
            c.commit(); c.close(); return self._json(200, {'ok': True})
        if p.path == '/api/admin/delete' and self._admin():
            code = str(b.get('code', '')).strip().upper()
            c = db()
            c.execute('DELETE FROM activations WHERE code=?', (code,))
            c.execute('DELETE FROM keys WHERE code=?', (code,))
            c.execute('DELETE FROM charges WHERE code=?', (code,))
            c.commit(); c.close(); return self._json(200, {'ok': True})
        if p.path == '/api/admin/restore' and self._admin():
            ks = b.get('keys') or []; ps = b.get('prices') or []
            c = db(); n = 0
            for k in ks:
                if not k.get('code'): continue
                c.execute('INSERT INTO keys(code,buyer,plan,pcs,created_at,valid_until,updates_until,blocked,note) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(code) DO NOTHING',
                          (k.get('code'), k.get('buyer',''), k.get('plan','mensal'), int(k.get('pcs') or 1), k.get('created_at') or iso(now()),
                           k.get('valid_until') or '', k.get('updates_until') or '', int(k.get('blocked') or 0), k.get('note','')))
                n += c.total_changes and 1
            for r in ps:
                c.execute('INSERT INTO prices(plan,pcs,price) VALUES(?,?,?) ON CONFLICT(plan,pcs) DO UPDATE SET price=excluded.price',
                          (r.get('plan'), int(r.get('pcs') or 1), int(r.get('price') or 0)))
            c.commit(); c.close(); return self._json(200, {'ok': True, 'restored': len(ks)})
        if p.path == '/api/admin/update' and self._admin():
            ver = str(b.get('version', '')).strip(); notes = str(b.get('notes', '')).strip()[:400]
            data = b.get('file_base64') or ''
            if ver and not data:
                c = db(); c.execute('DELETE FROM updates WHERE version=?', (ver,)); c.commit(); c.close()
                return self._json(200, {'ok': True, 'deleted': ver})
            if not ver: return self._json(400, {'error': 'Informe a versão.'})
            raw = base64.b64decode(data)
            fn = 'event-bar-%s.exe' % re.sub(r'[^0-9.]', '', ver)
            with open(os.path.join(UP_DIR, fn), 'wb') as f: f.write(raw)
            c = db(); c.execute('INSERT INTO updates(version,filename,notes,uploaded_at) VALUES(?,?,?,?) ON CONFLICT(version) DO UPDATE SET filename=excluded.filename,notes=excluded.notes,uploaded_at=excluded.uploaded_at',
                                (ver, fn, notes, iso(now())))
            c.commit(); c.close(); return self._json(200, {'ok': True, 'version': ver})
        return self._json(404, {'error': 'rota não encontrada'})

if __name__ == '__main__':
    schema()
    if not ADMIN_TOKEN:
        ADMIN_TOKEN = get_meta('admin_token') or secrets.token_hex(16)
        set_meta('admin_token', ADMIN_TOKEN)
        print('ADMIN TOKEN (guarde):', ADMIN_TOKEN)
    print('Servidor de licenças Event Bar na porta', PORT)
    ThreadingHTTPServer(('0.0.0.0', PORT), H).serve_forever()
