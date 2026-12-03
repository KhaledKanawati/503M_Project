"""Bounded offline backup, restore and rotation; never exposed through the web application."""
from io import BytesIO
from pathlib import Path,PurePosixPath
import hashlib,json,os,secrets,sqlite3,sys,zipfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from market.backups import key as backup_key
from market.local import prepare_marketplace_certificate
from .bootstrap import PARTS, certificate, seal

MAGIC=b'MSQDOCKER1'
MAXIMUM=512*1024*1024
FOLDERS=set(PARTS)-{'clamav-definitions'}
SECRET_NAMES={'pii.key','lookup.key','media.key','gateway_hmac.key','upload_hmac.key',
    'app_audit.key','gateway_audit.key','proxy_token.key','signing.key',
    'marketplace.pem','gateway.pem','decoder.pem','collector.pem','scanproxy.pem','decoder_scan.key','pii-ring.json','lookup-ring.json'}
PUBLIC_NAMES={'marketplace.pem','marketplace-server.pem','marketplace.cer','gateway.pem','decoder.pem','collector.pem','backend.pem','scanproxy.pem'}


def allowed(name):
    path=PurePosixPath(name)
    if str(path)!=name or any(c in name for c in '\\:\0') or '..' in path.parts or path.is_absolute():return False
    p=path.parts
    if len(p)==2:
        return (p[0]=='app-data' and p[1]=='marketplace.db' or p[0]=='gateway-data' and p[1]=='gateway.db'
            or p[0]=='operator-secrets' and p[1] in {'initialized.json','mfa-tickets.json'}
            or p[0]=='edge-secrets' and p[1]=='nginx.conf')
    if len(p)!=3:return False
    if p[0] in FOLDERS and p[0].endswith('-secrets'):
        return p[1]=='secrets' and p[2] in SECRET_NAMES or p[1]=='certificates' and p[2] in PUBLIC_NAMES
    if p[:2]==('collector-data','audit'):
        import re
        return p[2] in {'head.json','verification.pub','alert.json'} or bool(re.fullmatch(r'events-[0-9]{8}\.jsonl',p[2]))
    return False


def snapshot(path):
    source=sqlite3.connect(path);memory=sqlite3.connect(':memory:')
    try:
        source.backup(memory)
        if memory.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise ValueError('Database integrity failed')
        value=bytearray(memory.serialize());value[18:20]=b'\x01\x01';return bytes(value)
    finally:source.close();memory.close()


def create(state,password):
    data=BytesIO();used=0;manifest={}
    with zipfile.ZipFile(data,'w',compression=zipfile.ZIP_DEFLATED) as archive:
        for folder in sorted(FOLDERS):
            for path in sorted((state/folder).rglob('*')):
                name=path.relative_to(state).as_posix()
                if not path.is_file():continue
                if path.is_symlink():raise ValueError('Backup links are forbidden')
                if not allowed(name):
                    if path.name.endswith(('-wal','-shm')):continue
                    raise ValueError('Unrecognized state needs operator review before backup')
                if path.stat().st_size+used>MAXIMUM:raise ValueError('Backup exceeds 512 MiB')
                value=snapshot(path) if path.suffix=='.db' else path.read_bytes()
                used+=len(value)
                if used>MAXIMUM:raise ValueError('Backup exceeds 512 MiB')
                archive.writestr(name,value)
                manifest[name]={'bytes':len(value),'sha256':hashlib.sha256(value).hexdigest()}
        archive.writestr('backup.json',json.dumps({'version':1,'files':manifest}))
    salt,nonce=secrets.token_bytes(16),secrets.token_bytes(12)
    return MAGIC+salt+nonce+AESGCM(backup_key(password,salt)).encrypt(nonce,data.getvalue(),MAGIC)


def inspect(raw,password):
    if not raw.startswith(MAGIC) or len(raw)>MAXIMUM+65536:raise ValueError('Invalid Docker backup')
    p=len(MAGIC);salt=raw[p:p+16];nonce=raw[p+16:p+28]
    plain=AESGCM(backup_key(password,salt)).decrypt(nonce,raw[p+28:],MAGIC)
    result={}
    with zipfile.ZipFile(BytesIO(plain)) as archive:
        infos=archive.infolist();names=[i.filename for i in infos]
        if len(set(names))!=len(names) or len(names)>2000 or sum(i.file_size for i in infos)>MAXIMUM+65536:
            raise ValueError('Invalid or oversized backup entries')
        manifest=json.loads(archive.read('backup.json'))
        if manifest.get('version')!=1 or set(names)!=(set(manifest['files'])|{'backup.json'}):raise ValueError('Incomplete backup')
        for name,record in manifest['files'].items():
            if not allowed(name):raise ValueError('Unsafe backup path')
            value=archive.read(name)
            if len(value)!=record['bytes'] or hashlib.sha256(value).hexdigest()!=record['sha256']:raise ValueError('Backup mismatch')
            result[name]=value
    if not {'app-data/marketplace.db','gateway-data/gateway.db','operator-secrets/initialized.json'}<=set(result):
        raise ValueError('Missing required Docker state')
    return result


def restore(raw,state,password,*,ownership=True):
    files=inspect(raw,password)
    for part in PARTS:
        path=state/part;path.mkdir(parents=True,exist_ok=True)
        if any(path.iterdir()):raise ValueError('Restore requires new empty Docker volumes')
    from .bootstrap import write
    for name,value in files.items():
        path=state.joinpath(*PurePosixPath(name).parts)
        write(path,value)
    # A restored database must not revive sessions or spent recovery material.
    db=sqlite3.connect(state/'app-data/marketplace.db')
    try:
        db.execute('PRAGMA foreign_keys=ON')
        for table in ('mfa_sessions','mfa_enrollment_grants','mfa_pending','sessions','mfa_recovery','mfa_enrollment_tickets'):
            db.execute('DELETE FROM '+table)
        db.commit()
        if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise ValueError('Restored database failed integrity')
    finally:db.close()
    (state/'operator-secrets/mfa-tickets.json').write_text('{}')
    seal(state,ownership=ownership,refresh_edge=True)


def rotate(state,action,*,ownership=True):
    app_root=state/'app-secrets';location=state/'app-data/marketplace.db'
    if action in {'rotate-pii','rotate-lookup'}:
        from manage import rotate_pii,rotate_lookup
        (rotate_pii if action=='rotate-pii' else rotate_lookup)(app_root,location)
    elif action=='rotate-service-keys':
        pairs=[('gateway_hmac',('app-secrets','gateway-secrets')),('upload_hmac',('app-secrets','decoder-secrets')),
            ('app_audit',('app-secrets','collector-secrets')),('gateway_audit',('gateway-secrets','collector-secrets')),
            ('decoder_scan',('decoder-secrets','scanproxy-secrets')),
            ('proxy_token',('app-secrets','edge-secrets')),('media',('app-secrets',))]
        for name,folders in pairs:
            value=secrets.token_urlsafe(48).encode() if name=='proxy_token' else secrets.token_bytes(32)
            for folder in folders:(state/folder/'secrets'/(name+'.key')).write_bytes(value)
        from .edge import configuration
        token=(state/'edge-secrets/secrets/proxy_token.key').read_text()
        (state/'edge-secrets/nginx.conf').write_text(configuration(state/'edge-secrets',token))
    elif action=='rotate-tls':
        roots={'marketplace':'app-secrets','gateway':'gateway-secrets','decoder':'decoder-secrets','collector':'collector-secrets','scanproxy':'scanproxy-secrets'}
        certs={}
        for role,folder in roots.items():
            root=state/folder
            for name in ('secrets/'+role+'.pem','certificates/'+role+'.pem'):(root/name).unlink()
            if role=='marketplace':(root/'certificates/marketplace-server.pem').unlink()
            certs[role]=certificate(root,role)
        for role,needed in {'app-secrets':('gateway','decoder','collector'),'gateway-secrets':('collector',),'edge-secrets':('marketplace',),'decoder-secrets':('scanproxy',)}.items():
            for other in needed:(state/role/'certificates'/('backend.pem' if role=='edge-secrets' else other+'.pem')).write_bytes(certs[other])
        edge=state/'edge-secrets'
        for name in ('secrets/marketplace.pem','certificates/marketplace.pem','certificates/marketplace-server.pem'):(edge/name).unlink()
        prepare_marketplace_certificate(edge/'secrets',edge/'certificates')
    elif action=='refresh-edge':pass
    else:raise ValueError('Unknown maintenance operation')
    seal(state,ownership=ownership,refresh_edge=True)


def reset_account(state,email,password,*,ownership=True):
    from manage import reset_account as reset
    def ticket_store(email,ticket):
        path=state/'operator-secrets/mfa-tickets.json'
        data=json.loads(path.read_bytes()) if path.exists() else {}
        data[email]=ticket
        temporary=path.with_suffix('.new')
        from .bootstrap import write
        write(temporary,json.dumps(data).encode());temporary.replace(path)
    reset(state/'app-secrets',email,password,state/'app-data/marketplace.db',ticket_store=ticket_store)
    seal(state,ownership=ownership,refresh_edge=True)


def main():
    if os.name!='posix' or os.geteuid()!=0:raise SystemExit('Use the networkless offline maintenance profile')
    os.umask(0o077);action=sys.argv[1];state=Path('/state')
    if action in {'backup','restore','verify-backup'}:
        request=json.loads(sys.stdin.buffer.readline(2049))
        password=request['passphrase']
        if action=='backup':sys.stdout.buffer.write(create(state,password))
        else:
            raw=sys.stdin.buffer.read(MAXIMUM+65537)
            if action=='restore':restore(raw,state,password)
            else:inspect(raw,password)
            print('Docker backup '+('restored into new volumes.' if action=='restore' else 'verified.'))
    elif action=='reset-account':
        request=json.loads(sys.stdin.buffer.readline(2049))
        reset_account(state,request['email'],request['password'])
        print('Account credentials reset; old sessions and factors revoked. Use docker.py tickets for staff enrollment.')
    elif action=='verify-logs':
        from market.audit_store import verify
        directory=state/'collector-data/audit'
        count,_=verify(directory,(directory/'verification.pub').read_bytes());print('Verified signed audit records:',count)
    else:
        rotate(state,action);print('Offline rotation completed. Restart the complete stack; TLS rotation needs renewed browser trust.')


if __name__=='__main__':
    try:main()
    except Exception as error:
        print('Offline operation failed ('+type(error).__name__+'). Keep the backup and review the stopped state before retrying.',file=sys.stderr)
        raise SystemExit(1)
