"""Beginner-facing Docker commands. Uses only the host Python standard library."""
import argparse
from getpass import getpass
import json,os,re,secrets,shutil,socket,subprocess,sys
from pathlib import Path

BASE=Path(__file__).resolve().parent
RUNNING={'marketplace','gateway','decoder','collector','scanner','updater','edge','scanproxy'}
UNIT_FILES=['test_accounts.py','test_catalog.py','test_checkout.py','test_gateway.py','test_mfa.py',
    'test_photos.py','test_media.py','test_surface.py','test_slide_access.py','test_slide_inputs.py',
    'test_slide_flows.py','test_planner_contract.py','test_scanner_protocol.py','test_docker.py']


def command(project):
    if not re.fullmatch(r'[a-z][a-z0-9-]{2,47}',project):raise ValueError('Use a short lower-case Docker project name')
    executable=shutil.which('docker')
    if not executable:
        for folder in ('C:/Program Files/Docker/Docker/resources/bin',str(Path.home()/'AppData/Local/Programs/DockerDesktop/resources/bin')):
            candidate=Path(folder)/'docker.exe'
            if candidate.is_file():executable=str(candidate);break
    if not executable:raise RuntimeError('Docker is not installed. Follow DOCKER.md, start Docker Desktop, then open a new terminal.')
    info=subprocess.run([executable,'info','--format','{{.OSType}}'],capture_output=True,text=True,timeout=20)
    if info.returncode or info.stdout.strip()!='linux':
        raise RuntimeError('Start Docker Desktop with its Linux containers/WSL 2 backend. See DOCKER.md.')
    result=[executable,'compose','--project-directory',str(BASE),'-f',str(BASE/'compose.yaml'),'-p',project]
    subprocess.run(result+['config','--quiet'],check=True,cwd=BASE,timeout=30,capture_output=True)
    return result


def run(cmd,*args,**kwargs):
    return subprocess.run(cmd+list(args),cwd=BASE,check=True,**kwargs)


def states(cmd):
    result=run(cmd,'ps','-a','--format','json',capture_output=True,text=True).stdout.strip()
    if not result:return []
    try:data=json.loads(result)
    except json.JSONDecodeError:data=[json.loads(line) for line in result.splitlines()]
    return data if isinstance(data,list) else [data]


def stopped(cmd):
    if any(r.get('State')=='running' and r.get('Service') in RUNNING for r in states(cmd)):
        raise RuntimeError('Stop the complete Docker store first: python docker.py stop. Offline maintenance must not run against a live store.')


def ports_free():
    for port in (8080,8443,8444):
        with socket.socket() as sock:
            try:sock.bind(('127.0.0.1',port))
            except OSError:raise RuntimeError(f'Port {port} is occupied. Stop the native or other demo stack before Docker startup.') from None


def certificate(cmd,project):
    target=BASE/'docker-runtime'/project/'certificates';target.mkdir(parents=True,exist_ok=True)
    for name in ('marketplace.cer','marketplace.pem'):
        run(cmd,'cp',f'edge:/run/market/edge/certificates/{name}',str(target/name),capture_output=True)
    return target


def startup(cmd,project):
    if not any(r.get('Service')=='edge' and r.get('State')=='running' for r in states(cmd)):ports_free()
    run(cmd,'up','--build','--detach','--wait','--wait-timeout','1200')
    target=certificate(cmd,project)
    print('Open https://127.0.0.1:8443 . Public trust certificate:',target/'marketplace.cer')
    print('The first signature download may take several minutes. Data stays in private Docker volumes.')


def maintenance(cmd,action,path,email=None):
    stopped(cmd)
    run(cmd,'build','initialize')
    args=['run','--rm','--no-deps','-T','maintenance',action]
    if action in {'backup','restore','verify-backup'}:
        if path is None:raise ValueError('Supply --file with the encrypted backup filename')
        if action=='backup' and path.exists():raise ValueError('Choose a new backup filename; existing files are never overwritten')
        password=getpass('Separate backup passphrase (20–256 characters): ')
        if not 20<=len(password)<=256:raise ValueError('Use a passphrase of 20–256 characters')
        if action=='backup' and getpass('Repeat passphrase: ')!=password:raise ValueError('Passphrases do not match')
        request=json.dumps({'passphrase':password}).encode()+b'\n'
        if action!='backup':
            if path.stat().st_size>512*1024*1024+65536:raise ValueError('Backup is too large')
            request+=path.read_bytes()
        result=run(cmd,*args,input=request,capture_output=True)
        del password,request
        if action=='backup':
            if not result.stdout.startswith(b'MSQDOCKER1'):raise RuntimeError('No authenticated backup was returned')
            with path.open('xb') as stream:stream.write(result.stdout)
            print('Encrypted Docker backup saved:',path.resolve())
        else:print(result.stdout.decode().strip())
    elif action=='reset-account':
        if not email:raise ValueError('Supply --email for the account to recover')
        password=getpass('New account passphrase: ')
        if password!=getpass('Repeat account passphrase: '):raise ValueError('Passphrases do not match')
        run(cmd,*args,input=json.dumps({'email':email,'password':password}).encode()+b'\n')
    else:run(cmd,*args)


def verify(cmd,*,browser=False,comprehensive=False):
    # Only fresh verifier-owned volumes are removed. The normal store is never reset.
    ports_free();project='market-square-check-'+secrets.token_hex(5)
    test_cmd=cmd[:-1]+[project];assert test_cmd[-2]=='-p' and project.startswith('market-square-check-')
    record={'docker_live':'failed','project':project};created=False
    evidence=BASE/'docker-runtime'/'verification';evidence.mkdir(parents=True,exist_ok=True)
    try:
        created=True;startup(test_cmd,project)
        from deploy.docker.topology import UIDS
        controls={}
        for role in ('marketplace','gateway','decoder','collector','scanproxy','edge','scanner','updater'):
            identity=run(test_cmd,'exec','-T',role,'id','-u',capture_output=True,text=True)
            assert int(identity.stdout.strip())==UIDS[role]!=0
            container=run(test_cmd,'ps','-q',role,capture_output=True,text=True).stdout.strip()
            inspected=subprocess.run([test_cmd[0],'inspect','--format','{{json .HostConfig}}',container],
                check=True,capture_output=True,text=True)
            config=json.loads(inspected.stdout)
            assert config['ReadonlyRootfs'] and 'ALL' in config['CapDrop']
            assert any(v.startswith('no-new-privileges') for v in config['SecurityOpt'])
            assert config['Memory']>0 and config['NanoCpus']>0 and 0<config['PidsLimit']<=64
            assert not config.get('Privileged') and not config.get('Binds')
            published=config.get('PortBindings') or {}
            if role=='edge':assert all(b['HostIp']=='127.0.0.1' for rows in published.values() for b in rows)
            else:assert not published
            controls[role]={'uid':UIDS[role],'readonly_root':True,'capabilities_dropped':True,
                'no_new_privileges':True,'memory_bytes':config['Memory'],'cpu_nanos':config['NanoCpus'],
                'pids':config['PidsLimit'],'no_host_bind_mounts':True,'published_ports':published}
        record['runtime_controls']=controls
        for role in ('marketplace','gateway','decoder','collector','scanproxy'):
            run(test_cmd,'exec','-T',role,'python','-m','deploy.docker.verify_runtime',role)
        ticket_result=run(test_cmd,'run','--rm','--no-deps','-T','operator','tickets',capture_output=True,text=True).stdout
        tickets=json.loads(ticket_result[ticket_result.index('{'):])
        from deploy.docker.verify_stack import verify_api
        if comprehensive:
            import runpy
            suite=runpy.run_path(str(BASE/'tests/live_journey.py'))
            journey=suite['run'](certificate(test_cmd,project)/'marketplace.pem',tickets,evidence/'journey-attempt.json')
            runpy.run_path(str(BASE/'tests/live_extension.py'))['extend'](journey)
            boundaries=[]
            for role in ('marketplace','gateway','decoder'):
                output=run(test_cmd,'exec','-T',role,'python','-m','deploy.docker.verify_boundaries',role,capture_output=True,text=True).stdout
                boundaries.extend(json.loads(output))
            record['comprehensive']=suite['summary'](journey,boundaries)
            record['api_checks']=[{k:c[k] for k in ('method','path','actual_status')} for c in journey.cases]
        else:
            record['api_checks']=verify_api(certificate(test_cmd,project)/'marketplace.pem',tickets,stress=not browser)
        if browser:
            node=os.environ.get('MARKET_NODE') or shutil.which('node')
            if not node:raise RuntimeError('Install Node and Playwright as described in DOCKER.md, or omit --browser')
            environment=os.environ.copy();environment.pop('MARKET_FINANCE_TICKET',None)
            subprocess.run([node,str(BASE/'tests/browser-smoke.cjs'),'https://127.0.0.1:8443'],cwd=BASE,env=environment,check=True,timeout=240)
            record['browser']='passed (staff MFA is covered by the API verifier)'
            from deploy.docker.verify_stack import login_load
            record['concurrent_login_statuses']=login_load(certificate(test_cmd,project)/'marketplace.pem')
        else:record['browser']='not requested'
        # Fail-closed behavior is checked with the actual scanner stopped, then restored.
        run(test_cmd,'stop','scanner')
        run(test_cmd,'exec','-T','decoder','python','-m','deploy.docker.verify_runtime','scanner-outage')
        run(test_cmd,'up','--detach','--wait','--wait-timeout','300','scanner')
        record['docker_live']='passed'
        print('Docker isolation, normal API flows, attack cases and scanner-outage checks passed.')
    except BaseException:
        diagnostics=subprocess.run(test_cmd+['logs','--no-color','--tail','120'],cwd=BASE,capture_output=True,text=True)
        (evidence/'failed-services.txt').write_text(diagnostics.stdout,encoding='utf-8')
        raise
    finally:
        (evidence/'latest.json').write_text(json.dumps(record,indent=2)+'\n',encoding='utf-8')
        if created:run(test_cmd,'down','--volumes','--timeout','20')


def main():
    parser=argparse.ArgumentParser(description='Manage the isolated Docker demo. See DOCKER.md for first setup.')
    parser.add_argument('action',choices=['start','stop','status','logs','certificate','tickets','verify','unit-tests',
        'backup','verify-backup','restore','rotate-pii','rotate-lookup','rotate-service-keys','rotate-tls','refresh-edge','reset-account','verify-logs'])
    parser.add_argument('--project',default='market-square')
    parser.add_argument('--file',type=Path)
    parser.add_argument('--email')
    parser.add_argument('--browser',action='store_true')
    parser.add_argument('--comprehensive',action='store_true',help='Exercise every documented operation and all checked-in slide input probes against fresh Docker volumes')
    args=parser.parse_args();cmd=command(args.project)
    if args.action=='start':startup(cmd,args.project)
    elif args.action=='stop':run(cmd,'down','--timeout','20');print('Stopped. All store volumes are preserved.')
    elif args.action=='status':run(cmd,'ps','-a')
    elif args.action=='logs':run(cmd,'logs','--tail','100')
    elif args.action=='certificate':print(certificate(cmd,args.project))
    elif args.action=='tickets':run(cmd,'run','--rm','--no-deps','-T','operator','tickets')
    elif args.action=='verify':verify(cmd,browser=args.browser,comprehensive=args.comprehensive)
    elif args.action=='unit-tests':
        docker=cmd[0]
        subprocess.run([docker,'build','--platform','linux/amd64','-f','deploy/docker/Dockerfile','--target','verification','-t','market-square-tests:docker-v1','.'],cwd=BASE,check=True)
        subprocess.run([docker,'run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
            '--user','10101:10101','--memory','2g','--pids-limit','128','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777',
            'market-square-tests:docker-v1','-q','-m','not live','-p','no:cacheprovider','--basetemp=/tmp/tests',
            *['tests/'+name for name in UNIT_FILES]],cwd=BASE,check=True)
    else:
        if args.action=='restore' and args.project=='market-square':
            raise ValueError('Restore into a NEW project, for example --project market-square-restored')
        maintenance(cmd,args.action,args.file,args.email)


if __name__=='__main__':
    try:main()
    except (RuntimeError,ValueError,OSError,subprocess.SubprocessError) as error:
        print(str(error) if not isinstance(error,subprocess.SubprocessError) else 'Docker command failed. Check Docker Desktop and DOCKER.md; data was not reset.',file=sys.stderr)
        raise SystemExit(1)
