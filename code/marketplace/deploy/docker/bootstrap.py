"""Networkless one-shot initialization. It never imports or copies the Windows runtime."""
from datetime import datetime, timedelta, timezone
import hashlib, ipaddress, json, os, re, secrets, uuid
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from market.app import create_app
from market.accounts import insert_user
from market.db import connect, transaction
from market.local import private_write, prepare_marketplace_certificate
from market.mfa import issue_ticket
from seed import ACCOUNTS, PRODUCTS, SECOND_STORE, add_demo_photos
from .topology import UIDS

STATE = Path('/state')
PARTS = ('app-secrets', 'app-data', 'gateway-secrets', 'gateway-data', 'decoder-secrets',
         'collector-secrets', 'collector-data', 'edge-secrets', 'operator-secrets', 'clamav-definitions','scanproxy-secrets')
OWNERS={'app-secrets':UIDS['marketplace'],'app-data':UIDS['marketplace'],
    'gateway-secrets':UIDS['gateway'],'gateway-data':UIDS['gateway'],
    'decoder-secrets':UIDS['decoder'],'collector-secrets':UIDS['collector'],
    'collector-data':UIDS['collector'],'edge-secrets':UIDS['edge'],
    'operator-secrets':UIDS['marketplace'],'clamav-definitions':UIDS['scanner'],'scanproxy-secrets':UIDS['scanproxy']}


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    private_write(path, raw)


def configuration_revision():
    base=Path(__file__).resolve().parents[2]
    files=('deploy/docker/edge.py','deploy/docker/topology.py','market/nginx.py','nginx/nginx.conf.template','nginx/media.conf.template')
    return hashlib.sha256(b''.join(name.encode()+b'\0'+(base/name).read_bytes()+b'\0' for name in files)).hexdigest()


def seal(state, *, ownership=True, refresh_edge=False):
    if refresh_edge:
        from .edge import configuration
        proxy=(state/'edge-secrets/secrets/proxy_token.key').read_bytes()
        if proxy!=(state/'app-secrets/secrets/proxy_token.key').read_bytes():
            raise RuntimeError('Proxy credentials must match before sealing Docker state')
        target=state/'edge-secrets/nginx.conf';temporary=target.with_suffix('.new')
        write(temporary,configuration(state/'edge-secrets',proxy.decode('ascii')).encode())
        temporary.replace(target)
    roots=[state/part for part in PARTS if part.endswith('-secrets') and part!='operator-secrets']
    fingerprints={p.relative_to(state).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
                  for root in roots for p in root.rglob('*') if p.is_file()}
    if ownership:
        if os.name!='posix' or os.geteuid()!=0:raise RuntimeError('Use the networkless Linux initializer or offline maintenance container')
        for part,uid in OWNERS.items():
            folder=state/part;folder.mkdir(exist_ok=True)
            for path in [folder,*folder.rglob('*')]:
                if path.is_symlink():raise RuntimeError('Links are forbidden in private state')
                os.chown(path,uid,uid);os.chmod(path,0o700 if path.is_dir() else 0o600)
    marker=state/'operator-secrets/initialized.json';temporary=marker.with_suffix('.new')
    write(temporary,json.dumps({'version':1,'configuration':configuration_revision(),'keys':fingerprints},indent=2).encode())
    if ownership:os.chown(temporary,UIDS['marketplace'],UIDS['marketplace'])
    temporary.replace(marker)


def certificate(root, name):
    key=ec.generate_private_key(ec.SECP256R1());now=datetime.now(timezone.utc)
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Market Square '+name)])
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5))
        .not_valid_after(now+timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name),x509.DNSName('scanner' if name=='scanproxy' else name),x509.DNSName('localhost'),
            x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
        .sign(key,hashes.SHA256()))
    write(root/'secrets'/f'{name}.pem', key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    public=cert.public_bytes(serialization.Encoding.PEM)
    write(root/'certificates'/f'{name}.pem',public)
    if name=='marketplace':write(root/'certificates/marketplace-server.pem',public)
    return public


def populate(app, path):
    db=connect(path)
    try:
        with app.app_context(), transaction(db,write=True):
            if db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
                raise RuntimeError('Initialization refuses a nonempty unrecognized database')
            ids={email:insert_user(db,email,name,'+96170000000',password,role,status,store,role=='admin')
                 for email,name,password,role,status,store in ACCOUNTS}
            db.executemany('INSERT INTO products(id,seller_id,name,description,price_cents,stock,status) VALUES (?,?,?,?,?,?,?)',
                [(uuid.uuid4().hex,ids['seller@market.example'],*product) for product in PRODUCTS]
                +[(uuid.uuid4().hex,ids[SECOND_STORE[0]],*product) for product in SECOND_STORE[1]])
            db.execute("INSERT INTO products VALUES (?,?,?,?,?,?,'Draft')",
                (uuid.uuid4().hex,ids['draft@market.example'],'Harbor pencil case','Awaiting seller verification.',800,6))
            add_demo_photos(db)
            today=datetime.now(timezone.utc).date();yesterday=today-timedelta(days=1)
            end=today+timedelta(days=365);old=today-timedelta(days=7)
            db.executemany('INSERT INTO coupons(code,kind,value,starts,ends,max_uses) VALUES (?,?,?,?,?,?)',[
                ('WELCOME10','percentage',1000,str(yesterday),str(end),100),
                ('EXPIRED5','fixed',500,str(old),str(yesterday),50),
                ('SINGLEUSE','fixed',500,str(yesterday),str(end),1),
                ('HALFUP','percentage',5000,str(yesterday),str(end),100)])
            tickets={email:issue_ticket(db,ids[email]) for email,_,_,role,_,_ in ACCOUNTS if role in ('admin','finance')}
        return tickets
    finally:db.close()


def initialize(state=STATE, *, ownership=True):
    marker=state/'operator-secrets/initialized.json'
    if marker.exists():
        manifest=json.loads(marker.read_bytes())
        if manifest.get('version')!=1:raise RuntimeError('Unknown Docker state version')
        if manifest.get('configuration')!=configuration_revision():
            raise RuntimeError('Docker edge rules changed. Stop the stack and run docker.py refresh-edge before restarting.')
        if (type(manifest.get('keys')) is not dict or not 30<=len(manifest['keys'])<=100
                or not all(type(v) is str and re.fullmatch(r'[0-9a-f]{64}',v) for v in manifest['keys'].values())):
            raise RuntimeError('Invalid private Docker state manifest')
        for relative,digest in manifest['keys'].items():
            relative_path=Path(relative)
            if relative_path.is_absolute() or '..' in relative_path.parts or '\\' in relative:
                raise RuntimeError('Invalid Docker state manifest')
            path=state/relative
            if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
                raise RuntimeError('Docker key state changed; restore or review it before startup')
            if ownership and (path.stat().st_uid!=OWNERS[relative_path.parts[0]] or path.stat().st_mode&0o077):
                raise RuntimeError('Private Docker key ownership or permissions changed')
        if not (state/'app-data/marketplace.db').is_file() or not (state/'gateway-data/gateway.db').is_file():
            raise RuntimeError('Restore the matching Docker databases before startup')
        return False
    # Never silently regenerate keys after a partial initialization or lost marker.
    for part in PARTS:
        folder=state/part;folder.mkdir(parents=True,exist_ok=True,mode=0o700)
        if any(p.name!='lost+found' for p in folder.iterdir()):
            raise RuntimeError('Nonempty uninitialized Docker volume; operator review is required')
    roots={role:state/(role+'-secrets' if role!='marketplace' else 'app-secrets')
           for role in ('marketplace','gateway','decoder','collector','edge','scanproxy')}
    keys={name:secrets.token_bytes(32) for name in ('pii','lookup','media','gateway_hmac','upload_hmac','app_audit','gateway_audit','decoder_scan')}
    proxy=secrets.token_urlsafe(48).encode('ascii')
    assignments={'marketplace':('pii','lookup','media','gateway_hmac','upload_hmac','app_audit'),
                 'gateway':('gateway_hmac','gateway_audit'),'decoder':('upload_hmac','decoder_scan'),
                 'collector':('app_audit','gateway_audit'),'edge':(),'scanproxy':('decoder_scan',)}
    for role,names in assignments.items():
        for name in names:write(roots[role]/'secrets'/(name+'.key'),keys[name])
    for role in ('edge','marketplace'):write(roots[role]/'secrets/proxy_token.key',proxy)
    certs={role:certificate(roots[role],role) for role in ('marketplace','gateway','decoder','collector','scanproxy')}
    for role,needed in {'marketplace':('gateway','decoder','collector'),'gateway':('collector',),'edge':('marketplace',),'decoder':('scanproxy',)}.items():
        for other in needed:write(roots[role]/'certificates'/('backend.pem' if role=='edge' else other+'.pem'),certs[other])
    edge=roots['edge'];(edge/'certificates').mkdir(exist_ok=True)
    prepare_marketplace_certificate(edge/'secrets',edge/'certificates')
    signing=ed25519.Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,serialization.NoEncryption())
    write(roots['collector']/'secrets/signing.key',signing)
    app=create_app(state/'app-data/marketplace.db',pii_key=keys['pii'],lookup_key=keys['lookup'])
    tickets=populate(app,state/'app-data/marketplace.db')
    from market.gateway import create_gateway
    create_gateway(state/'gateway-data/gateway.db',key=keys['gateway_hmac'])
    write(state/'operator-secrets/mfa-tickets.json',json.dumps(tickets).encode())
    from .edge import configuration
    write(edge/'nginx.conf',configuration(edge,proxy.decode()).encode())
    # The marker is last. Failed partial state is never accepted as a completed deployment.
    seal(state,ownership=ownership)
    return True


if __name__=='__main__':
    os.umask(0o077)
    print('Docker volumes initialized.' if initialize() else 'Existing Docker state verified; no reseeding or key replacement.')
