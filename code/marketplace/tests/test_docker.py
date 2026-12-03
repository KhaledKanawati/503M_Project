"""Deployment boundaries and portable state behavior; no Docker daemon is needed for these tests."""
from pathlib import Path
from types import SimpleNamespace
import hashlib,json,secrets,time
import pytest
from cryptography.exceptions import InvalidTag
from cryptography import x509
from market.service_network import destination,peer_addresses
from market.internal import service,signature
from market.local import load_secret
from market.proxy import NginxOnly
from market import secret_store
from deploy.docker.bootstrap import initialize
from deploy.docker.maintenance import create,inspect,restore,rotate
from deploy.docker.topology import NETWORKS,UIDS

ROOT=Path(__file__).resolve().parents[1]


@pytest.fixture
def docker_state(tmp_path):
    state=tmp_path/'state';state.mkdir()
    assert initialize(state,ownership=False)
    return state


def headers(key,purpose,raw):
    stamp=str(int(time.time()));nonce=secrets.token_hex(16)
    return {'Content-Type':'application/json','X-Internal-Time':stamp,'X-Internal-Nonce':nonce,
        'X-Internal-MAC':signature(key,purpose,stamp,nonce,raw)}


@pytest.mark.parametrize('host',['http://gateway','gateway.example','127.0.0.2','169.254.169.254','host.docker.internal','gateway:18002','gateway/charge','GATEWAY','0.0.0.0','::1',None])
def test_deployment_destinations_cannot_become_arbitrary_fetches(host):
    with pytest.raises(ValueError):destination(host,'gateway')


@pytest.mark.parametrize('peers',[[],['0.0.0.0'],['::'],['224.0.0.1'],['127.0.0.1/8'],['gateway'],[1],[True],'127.0.0.1'])
def test_peer_configuration_rejects_wildcards_cidrs_and_nonaddresses(peers):
    with pytest.raises(ValueError):peer_addresses(peers)


def test_native_destinations_and_exact_compose_peers_are_immutable():
    assert destination('gateway','gateway')=='gateway'
    assert destination('127.0.0.1','gateway')=='127.0.0.1'
    values=['172.30.11.2'];allowed=peer_addresses(values);values[0]='172.30.11.99'
    assert allowed==frozenset({'172.30.11.2'}) and peer_addresses()==frozenset({'127.0.0.1'})


@pytest.mark.parametrize('peer,token_ok,status', [('172.30.11.2',True,200),('172.30.11.2',False,403),('172.30.11.3',True,403),('127.0.0.1',True,403)])
def test_proxy_requires_both_the_edge_peer_and_private_credential(app,peer,token_ok,status):
    token=secrets.token_urlsafe(48)
    app.wsgi_app=NginxOnly(app.wsgi_app,token,peers=('172.30.11.2',))
    result=app.test_client().get('/api/v1/products',base_url='https://127.0.0.1',
        environ_overrides={'REMOTE_ADDR':peer},headers={'X-Market-Proxy':token if token_ok else 'bad',
            'X-Market-Client-IP':'198.51.100.12','X-Forwarded-For':'172.30.11.2'})
    assert result.status_code==status


def test_internal_peer_is_not_a_substitute_for_hmac_or_tls():
    key=secrets.token_bytes(32);raw=b'{}'
    app=service(key,'decode',lambda raw:{'ok':True},128,peers=('172.30.13.2',),hosts=['decoder'])
    client=app.test_client();kwargs={'base_url':'https://decoder:18003','environ_overrides':{'REMOTE_ADDR':'172.30.13.2'}}
    signed=headers(key,'decode',raw)
    assert client.post('/decode',data=raw,headers=signed,**kwargs).status_code==200
    assert client.post('/decode',data=raw,headers=signed,**kwargs).status_code==401
    assert client.post('/decode',data=raw,headers=headers(b'x'*32,'decode',raw),**kwargs).status_code==401
    assert client.post('/decode',data=raw,headers=headers(key,'decode',raw),base_url='https://decoder',
        environ_overrides={'REMOTE_ADDR':'172.30.13.99'}).status_code==403
    assert client.post('/decode',data=raw,headers=headers(key,'decode',raw),base_url='http://decoder',
        environ_overrides={'REMOTE_ADDR':'172.30.13.2'}).status_code==403


def test_gateway_peer_spoof_cannot_reach_payment_ledger(tmp_path):
    from market.gateway import create_gateway
    from market.payment import signed_headers,wire_json
    from market.db import connect
    key=secrets.token_bytes(32);path=tmp_path/'gateway.db'
    app=create_gateway(path,key=key);app.config['GATEWAY_PEERS']=frozenset({'172.30.12.2'})
    raw=wire_json({'card_label':'TEST-APPROVE','amount_cents':125,'currency':'USD',
        'idempotency_key':'a'*64,'checkout_digest':'b'*64})
    client=app.test_client();signed=signed_headers(raw,key,'request')
    bad=client.post('/charge',data=raw,headers={**signed,'X-Forwarded-For':'172.30.12.2'},
        base_url='https://127.0.0.1',environ_overrides={'REMOTE_ADDR':'172.30.12.99'})
    assert bad.status_code==403
    db=connect(path);assert db.execute('SELECT count(*) FROM charges').fetchone()[0]==0;db.close()
    good=client.post('/charge',data=raw,headers=signed,base_url='https://127.0.0.1',
        environ_overrides={'REMOTE_ADDR':'172.30.12.2'})
    assert good.status_code==200


def test_rescan_has_the_same_exact_peer_boundary():
    from market.decoder_service import create_decoder
    class Scanner:
        called=0
        def scan(self,raw):self.called+=1
    scanner=Scanner();key=secrets.token_bytes(32);raw=b'demo image bytes'
    app=create_decoder(key,scanner,peers=('172.30.13.2',),hosts=['decoder']);client=app.test_client()
    for ip,expected in [('172.30.13.7',403),('172.30.13.2',200)]:
        result=client.post('/rescan',data=raw,headers=headers(key,'rescan',raw),base_url='https://decoder',
            environ_overrides={'REMOTE_ADDR':ip})
        assert result.status_code==expected
    assert scanner.called==1


def test_separate_audit_channels_cannot_forge_another_producer(tmp_path):
    from deploy.docker.application import collector
    from market.audit_store import verify
    root=tmp_path/'keys';(root/'secrets').mkdir(parents=True)
    app_key=gateway_key=None
    for name in ('app_audit','gateway_audit','signing'):
        path=root/'secrets'/(name+'.key');path.write_bytes(secrets.token_bytes(32));path.chmod(0o600)
    app_key=load_secret(root,'app_audit');gateway_key=load_secret(root,'gateway_audit')
    data=tmp_path/'data';app=collector(root,data);client=app.test_client();raw=b'{"event":"test"}'
    def send(path,key,purpose,peer,body=raw):
        return client.post(path,data=body,headers=headers(key,purpose,body),base_url='https://collector',environ_overrides={'REMOTE_ADDR':peer})
    assert send('/audit',app_key,'audit','172.30.14.2').status_code==200
    assert send('/gateway-audit',app_key,'gateway-audit','172.30.15.2').status_code==401
    assert send('/gateway-audit',gateway_key,'gateway-audit','172.30.14.2').status_code==403
    assert send('/gateway-audit',gateway_key,'gateway-audit','172.30.15.2').status_code==200
    assert send('/audit',app_key,'audit','172.30.14.2',b'{"event":"test","producer":"gateway"}').status_code==400
    assert send('/audit',app_key,'audit','172.30.14.2',b'{broken').status_code==400
    assert send('/gateway-audit',gateway_key,'gateway-audit','172.30.15.2',b'{"event":[]}').status_code==400
    directory=data/'audit';assert verify(directory,(directory/'verification.pub').read_bytes())[0]==2
    events=[json.loads(line)['event']['producer'] for p in directory.glob('events-*') for line in p.read_text().splitlines()]
    assert events==['marketplace','gateway']


def test_bootstrap_preserves_state_and_separates_keys(docker_state):
    state=docker_state
    before={p.relative_to(state).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in state.rglob('*') if p.is_file()}
    assert initialize(state,ownership=False) is False
    assert before=={p.relative_to(state).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in state.rglob('*') if p.is_file()}
    assert not (state/'app-secrets/secrets/signing.key').exists()
    assert not (state/'gateway-secrets/secrets/pii.key').exists()
    assert load_secret(state/'app-secrets','app_audit')!=load_secret(state/'gateway-secrets','gateway_audit')
    assert load_secret(state/'app-secrets','gateway_hmac')==load_secret(state/'gateway-secrets','gateway_hmac')
    edge=(state/'edge-secrets/nginx.conf').read_text()
    assert 'proxy_ssl_name marketplace;' in edge and 'proxy_ssl_verify on;' in edge
    assert 'https://marketplace:18001' in edge and 'backend.pem' in edge and 'listen 0.0.0.0:8443' in edge
    for name in ('fastcgi','uwsgi','scgi'):assert name+'_temp_path /tmp/nginx/'+name+';' in edge
    assert (state/'edge-secrets/certificates/backend.pem').read_bytes()!=(state/'edge-secrets/certificates/marketplace.pem').read_bytes()


def test_bootstrap_refuses_missing_keys_or_partial_initialization(docker_state,tmp_path):
    (docker_state/'app-secrets/secrets/pii.key').unlink()
    with pytest.raises((RuntimeError,OSError)):initialize(docker_state,ownership=False)
    partial=tmp_path/'partial';(partial/'app-data').mkdir(parents=True);(partial/'app-data/marketplace.db').write_bytes(b'existing')
    with pytest.raises(RuntimeError):initialize(partial,ownership=False)
    assert (partial/'app-data/marketplace.db').read_bytes()==b'existing'


def test_compose_enforces_layered_isolation_and_bounded_resources():
    spec=json.loads((ROOT/'compose.yaml').read_text());services=spec['services']
    assert set(services)=={'initialize','edge','marketplace','gateway','decoder','collector','scanner','scanproxy','updater','operator','maintenance'}
    for name,item in services.items():
        assert item['read_only'] and item['cap_drop']==['ALL'] and item['security_opt']==['no-new-privileges:true']
        assert item['mem_limit']==item['memswap_limit'] and item['pids_limit']<=64 and item['cpus']<=1.5
        assert 'size=' in item['tmpfs'][0] and 'noexec' in item['tmpfs'][0] and 'nosuid' in item['tmpfs'][0]
        assert all(v['type']=='volume' for v in item['volumes'])
        if name not in {'initialize','maintenance'}:assert not item['user'].startswith('0:') and not item.get('cap_add')
        if name!='edge':assert not item.get('ports')
        assert 'privileged' not in item and item.get('network_mode')!='host' and 'pid' not in item
    assert all(p.startswith('127.0.0.1:') for p in services['edge']['ports'])
    assert services['initialize']['network_mode']==services['operator']['network_mode']==services['maintenance']['network_mode']=='none'
    for role in ('marketplace','gateway','decoder','collector'):
        assert all(spec['networks'][network]['internal'] for network in services[role]['networks'])
        secret=next(v for v in services[role]['volumes'] if v['target'].startswith('/run/market/'))
        assert secret['read_only']
    for name,members in NETWORKS.items():
        assert set(members)=={role for role,item in services.items() if name in item.get('networks',{})}
        for role,address in members.items():assert services[role]['networks'][name]['ipv4_address']==address
    assert services['scanproxy']['network_mode']=='service:scanner' and services['scanproxy']['volumes'][0]['read_only']
    assert not set(services['updater']['networks'])&set(services['scanner']['networks'])
    scanner_volume=services['scanner']['volumes'][0];assert scanner_volume['read_only']
    startup=services['updater']['healthcheck']['test'][1]
    assert all('/'+name+'.cvd' in startup and '/'+name+'.cld' in startup for name in ('daily','main','bytecode'))


def test_base_images_and_linux_dependencies_are_pinned_without_windows_packages():
    proof=json.loads((ROOT/'evidence/docker-provenance.json').read_text())
    for role,file in [('python','Dockerfile'),('nginx','Dockerfile.edge'),('clamav','Dockerfile.scanner')]:
        assert proof['images'][role]['reference'] in (ROOT/'deploy/docker'/file).read_text()
        assert '@sha256:' in proof['images'][role]['reference']
    for name in ('requirements-linux.lock','requirements-linux-test.lock'):
        text=(ROOT/'deploy/docker'/name).read_text();assert 'pywin32' not in text.lower()
        assert all('=='+line.split('==')[1].split()[0] in line and '--hash=sha256:' in line for line in text.splitlines() if line and not line.startswith('#'))
    ignore=(ROOT/'.dockerignore').read_text();assert ignore.splitlines()[1]=='**'
    assert '!runtime' not in ignore and '!docker-runtime' not in ignore


def test_docker_backup_is_authenticated_and_restore_never_overwrites(docker_state,tmp_path):
    password='Independent Docker backup passphrase 2026!';raw=create(docker_state,password)
    assert b'Basket Buyer' not in raw and b'PRIVATE KEY' not in raw and raw.startswith(b'MSQDOCKER1')
    files=inspect(raw,password);assert 'app-data/marketplace.db' in files
    with pytest.raises(InvalidTag):inspect(raw[:-1]+bytes([raw[-1]^1]),password)
    with pytest.raises(InvalidTag):inspect(raw,'Different independent backup passphrase')
    with pytest.raises(ValueError):restore(raw,docker_state,password,ownership=False)
    target=tmp_path/'restored';restore(raw,target,password,ownership=False)
    assert initialize(target,ownership=False) is False
    assert load_secret(target/'app-secrets','pii')==load_secret(docker_state/'app-secrets','pii')


@pytest.mark.parametrize('action',['rotate-pii','rotate-lookup','rotate-service-keys','rotate-tls'])
def test_docker_offline_rotation_keeps_accounts_decryptable_and_updates_checkpoint(docker_state,monkeypatch,action):
    from market.app import create_app
    from market.db import connect
    from market.crypto import decrypt
    state=docker_state;root=state/'app-secrets';old_key=load_secret(root,'gateway_hmac')
    old_cert=(state/'edge-secrets/certificates/marketplace.cer').read_bytes()
    # Exercise the POSIX keyring format while the test runner remains on Windows.
    monkeypatch.setattr(secret_store,'os',SimpleNamespace(name='posix'))
    rotate(state,action,ownership=False)
    app=create_app(state/'app-data/marketplace.db',pii_key=load_secret(root,'pii'),lookup_key=load_secret(root,'lookup'),
        pii_keyring=secret_store.pii_keys(root),lookup_keyring=secret_store.lookup_keys(root))
    db=connect(app.config['DATABASE'])
    try:
        with app.app_context():
            from seed import ACCOUNTS
            assert {decrypt(r['email'],r['id'],'email') for r in db.execute('SELECT * FROM users')}=={a[0] for a in ACCOUNTS}
    finally:db.close()
    assert initialize(state,ownership=False) is False
    if action=='rotate-service-keys':
        assert load_secret(root,'gateway_hmac')!=old_key
        assert load_secret(root,'gateway_hmac')==load_secret(state/'gateway-secrets','gateway_hmac')
    if action=='rotate-tls':assert (state/'edge-secrets/certificates/marketplace.cer').read_bytes()!=old_cert


def test_linux_worker_limits_lower_both_hard_and_soft_bounds(monkeypatch):
    import sys
    from market.process_limits import linux_limits
    calls=[];fake=SimpleNamespace(**{name:i for i,name in enumerate(['RLIMIT_AS','RLIMIT_CORE','RLIMIT_FSIZE','RLIMIT_NOFILE','RLIMIT_NPROC','RLIMIT_CPU'])},
        prlimit=lambda pid,kind,value:calls.append((pid,kind,value)))
    monkeypatch.setitem(sys.modules,'resource',fake);linux_limits(123,256,3,1)
    assert len(calls)==6 and all(a==b for _,_,(a,b) in calls)
    assert (123,fake.RLIMIT_AS,(256*1024*1024,256*1024*1024)) in calls
    assert (123,fake.RLIMIT_CORE,(0,0)) in calls


def test_scan_relay_keeps_plain_clamav_local_and_requires_peer_mac_tls():
    from deploy.docker.scanning import create_scan_proxy
    from market.http import Problem
    class Scanner:
        def scan(self,raw):
            if raw==b'unsafe':raise Problem(400,'unsafe_image','The photo was rejected by the malware scanner.')
        def healthy(self):pass
    key=secrets.token_bytes(32);app=create_scan_proxy(key,Scanner());client=app.test_client()
    def send(path,purpose,key=key,peer='172.30.16.2',raw=b'clean'):
        return client.post(path,data=raw,headers=headers(key,purpose,raw),base_url='https://scanner:18005',environ_overrides={'REMOTE_ADDR':peer})
    assert send('/scan','scan').json=={'clean':True}
    assert send('/scan','scan',peer='172.30.16.3').status_code==403
    assert send('/scan','scan',key=b'x'*32).status_code==401
    assert send('/scan','scan',raw=b'unsafe').status_code==400
    assert send('/scan-health','scan-health',raw=b'{}').json=={'ready':True}
    assert send('/scan','scan-health').status_code==401
    config=(ROOT/'deploy/docker/clamd.conf').read_text()
    assert 'TCPAddr 127.0.0.1' in config and 'TCPAddr 0.0.0.0' not in config


@pytest.mark.parametrize('status,body,expected',[(200,b'{"clean":true}',None),(200,b'{"clean":false}',503),
    (200,b'not json',503),(400,b'{}',400),(503,b'{}',503),(302,b'{}',503)])
def test_remote_scanner_never_accepts_redirects_errors_or_ambiguous_replies(status,body,expected):
    from deploy.docker.scanning import RemoteAV
    from market.http import Problem
    client=object.__new__(RemoteAV);client.scan_client=SimpleNamespace(post=lambda raw,mime:(status,body))
    if expected is None:client.scan(b'image bytes')
    else:
        with pytest.raises(Problem) as error:client.scan(b'image bytes')
        assert error.value.status==expected


def test_docker_restore_revokes_sessions_and_used_recovery_material(docker_state,tmp_path):
    from market.app import create_app
    from market.db import connect
    root=docker_state/'app-secrets';dbpath=docker_state/'app-data/marketplace.db'
    app=create_app(dbpath,pii_key=load_secret(root,'pii'),lookup_key=load_secret(root,'lookup'))
    client=app.test_client();base='https://127.0.0.1'
    csrf=client.get('/api/v1/auth/csrf',base_url=base).json['csrf_token']
    assert client.post('/api/v1/auth/login',json={'email':'buyer@market.example','password':'Basket Buyer 2026!'},
        headers={'X-CSRF-Token':csrf},base_url=base).status_code==200
    db=connect(dbpath)
    session=db.execute('SELECT token_hash FROM sessions LIMIT 1').fetchone()[0]
    db.execute('INSERT INTO mfa_sessions VALUES (?)',(session,))
    db.execute('INSERT INTO mfa_enrollment_grants VALUES (?,?)',(session,2_000_000_000))
    db.close()
    password='Independent Docker backup passphrase 2026!';target=tmp_path/'restore'
    restore(create(docker_state,password),target,password,ownership=False)
    db=connect(target/'app-data/marketplace.db')
    for table in ('sessions','mfa_sessions','mfa_enrollment_grants','mfa_pending'):
        assert db.execute('SELECT count(*) FROM '+table).fetchone()[0]==0
    assert db.execute('PRAGMA foreign_key_check').fetchall()==[]
    assert db.execute('SELECT count(*) FROM mfa_recovery').fetchone()[0]==0
    db.close()


@pytest.mark.parametrize('name',['../escape.key','/absolute.key','app-secrets/../../escape.key',
    'app-data/C:\\escape.key','unrecognized/data.db','app-secrets/secrets/unexpected.key'])
def test_docker_backup_rejects_traversal_and_unrecognized_files(name):
    from deploy.docker.maintenance import allowed
    assert not allowed(name)


def test_docker_operator_does_not_show_a_traceback_when_docker_is_absent(monkeypatch):
    import importlib.util
    spec=importlib.util.spec_from_file_location('docker_command',ROOT/'docker.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    monkeypatch.setattr(module.shutil,'which',lambda name:None)
    monkeypatch.setattr(module.Path,'is_file',lambda self:False)
    with pytest.raises(RuntimeError,match='Docker is not installed'):module.command('market-square')


def test_existing_docker_state_refuses_stale_edge_rules_until_explicit_refresh(docker_state,monkeypatch):
    from deploy.docker import bootstrap
    before=(docker_state/'app-data/marketplace.db').read_bytes()
    monkeypatch.setattr(bootstrap,'configuration_revision',lambda:'f'*64)
    with pytest.raises(RuntimeError,match='refresh-edge'):initialize(docker_state,ownership=False)
    rotate(docker_state,'refresh-edge',ownership=False)
    assert initialize(docker_state,ownership=False) is False
    assert before==(docker_state/'app-data/marketplace.db').read_bytes()


def test_docker_lost_factor_recovery_uses_private_ticket_store(docker_state):
    from deploy.docker.maintenance import reset_account
    from market.app import create_app
    from market.crypto import email_key,password_matches,digest
    from market.db import connect
    root=docker_state/'app-secrets';path=docker_state/'app-data/marketplace.db'
    password='Recovered Finance passphrase 2026!'
    reset_account(docker_state,'finance@market.example',password,ownership=False)
    app=create_app(path,pii_key=load_secret(root,'pii'),lookup_key=load_secret(root,'lookup'))
    db=connect(path)
    try:
        with app.app_context():
            user=db.execute('SELECT * FROM users WHERE email_key=?',(email_key('finance@market.example'),)).fetchone()
            assert password_matches(user['password_hash'],password)
            assert not password_matches(user['password_hash'],'Ledger Finance 2026!')
            ticket=json.loads((docker_state/'operator-secrets/mfa-tickets.json').read_bytes())['finance@market.example']
            assert db.execute('SELECT ticket_hash FROM mfa_enrollment_tickets WHERE user_id=?',(user['id'],)).fetchone()[0]==digest(ticket)
            assert not db.execute('SELECT 1 FROM mfa_credentials WHERE user_id=?',(user['id'],)).fetchone()
    finally:db.close()
    assert initialize(docker_state,ownership=False) is False


@pytest.mark.parametrize('threads,maximum',[(0,8),(8,4),(4,17),(True,8)])
def test_wsgi_pool_rejects_unbounded_or_invalid_concurrency(threads,maximum,tmp_path):
    from market.server import https_server
    with pytest.raises(ValueError,match='worker bounds'):https_server(None,tmp_path,'marketplace',threads=threads,max_threads=maximum)
