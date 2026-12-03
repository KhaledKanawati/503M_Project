"""Executed inside containers by the explicit disposable Docker verifier."""
from pathlib import Path
import os,socket,stat,sys
from .topology import UIDS,PORTS


def reachable(host,port):
    try:
        with socket.create_connection((host,port),timeout=1):return True
    except OSError:return False


def check(role):
    status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    assert os.geteuid()==UIDS[role]!=0
    assert int(status['CapEff'].strip(),16)==0 and status['NoNewPrivs'].strip()=='1' and status['Seccomp'].strip()=='2'
    cgroup=Path('/sys/fs/cgroup')
    assert (cgroup/'memory.max').exists(),'Use a current Docker Desktop with cgroup v2'
    assert (cgroup/'memory.max').read_text().strip()!='max' and (cgroup/'pids.max').read_text().strip()!='max'
    assert (cgroup/'cpu.max').read_text().split()[0]!='max'
    mounts=Path('/proc/self/mountinfo').read_text().splitlines()
    readonly={line.split()[4] for line in mounts if 'ro' in line.split()[5].split(',')}
    assert '/' in readonly and '/run/market/'+role in readonly
    root=Path('/run/market')/role
    expected={
        'marketplace':{'pii.key','lookup.key','media.key','gateway_hmac.key','upload_hmac.key','app_audit.key','proxy_token.key','marketplace.pem'},
        'gateway':{'gateway_hmac.key','gateway_audit.key','gateway.pem'},
        'decoder':{'upload_hmac.key','decoder_scan.key','decoder.pem'},
        'collector':{'app_audit.key','gateway_audit.key','collector.pem','signing.key'},
        'scanproxy':{'decoder_scan.key','scanproxy.pem'}}
    actual={p.name for p in (root/'secrets').iterdir()}
    assert actual-{'pii-ring.json','lookup-ring.json'}==expected[role]
    for path in (root/'secrets').iterdir():
        assert path.stat().st_uid==UIDS[role] and not stat.S_IMODE(path.stat().st_mode)&0o077
    data=Path('/var/lib/market')
    if role=='marketplace':assert not (data/'gateway.db').exists()
    if role=='gateway':assert not (data/'marketplace.db').exists()
    if role=='collector':assert not (data/'marketplace.db').exists() and not (data/'gateway.db').exists()
    for other in ('marketplace','gateway','decoder','collector','edge','scanproxy'):
        if other!=role:assert not (root.parent/other).exists()
    assert not Path('/var/run/docker.sock').exists()
    # Inspect routing locally. The course verifier only targets this Docker machine.
    routes=Path('/proc/net/route').read_text().splitlines()[1:]
    assert not any(line.split()[1]=='00000000' for line in routes),'Backend must not have a default Internet route'
    blocked={'marketplace':[('scanner',3310)],'gateway':[('decoder',PORTS['decoder']),('scanner',3310)],
        'decoder':[('gateway',PORTS['gateway']),('scanner',3310)],'collector':[('decoder',PORTS['decoder'])],
        'scanproxy':[('gateway',PORTS['gateway']),('marketplace',PORTS['marketplace'])]}
    for target,port in blocked[role]:assert not reachable(target,port),(role,target)
    if role=='decoder':
        from .scanning import RemoteAV
        from market.local import load_secret
        scanner=RemoteAV(root/'certificates/scanproxy.pem',load_secret(root,'decoder_scan'));scanner.healthy()
        eicar=b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
        try:scanner.scan(eicar)
        except Exception as error:assert getattr(error,'code',None)=='unsafe_image'
        else:raise AssertionError('EICAR was not rejected')
    print(role+': nonroot, no capabilities, seccomp, readonly mounts, private keys and denied egress verified.')


if __name__=='__main__':
    if sys.argv[1]=='scanner-outage':
        from .scanning import RemoteAV
        from market.local import load_secret
        root=Path('/run/market/decoder')
        try:RemoteAV(root/'certificates/scanproxy.pem',load_secret(root,'decoder_scan')).scan(b'not malicious; scanner must still fail closed')
        except Exception as error:assert getattr(error,'status',None)==503
        else:raise AssertionError('Scanner outage was accepted')
        print('Scanner outage refused with 503.')
    else:check(sys.argv[1])
