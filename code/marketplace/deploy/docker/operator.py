"""Explicit local operator tool; this is not an HTTP endpoint or a shop role."""
from pathlib import Path
import json,os,sys
from market.app import create_app
from market.db import connect,transaction
from market.crypto import decrypt
from market.local import load_secret
from market.secret_store import pii_keys, lookup_keys
from market.mfa import issue_ticket
from .topology import UIDS


def tickets():
    root=Path('/run/market/marketplace');path=Path('/var/lib/market/marketplace.db')
    app=create_app(path,pii_key=load_secret(root,'pii'),lookup_key=load_secret(root,'lookup'),
                   pii_keyring=pii_keys(root),lookup_keyring=lookup_keys(root))
    db=connect(path)
    try:
        with app.app_context(),transaction(db,write=True):
            result={}
            for user in db.execute("SELECT * FROM users WHERE base_role IN ('admin','finance')").fetchall():
                if db.execute('SELECT 1 FROM mfa_credentials WHERE user_id=?',(user['id'],)).fetchone():continue
                email=decrypt(user['email'],user['id'],'email')
                result[email]=issue_ticket(db,user['id'])
            target=Path('/operator/mfa-tickets.json');temp=target.with_suffix('.new')
            with temp.open('w',encoding='utf-8') as stream:json.dump(result,stream)
            temp.replace(target)
        return result
    finally:db.close()


if __name__=='__main__':
    os.umask(0o077)
    if os.name!='posix' or os.geteuid()!=UIDS['marketplace'] or sys.argv[1:]!=['tickets']:
        raise SystemExit('Use docker.py tickets from the trusted operator terminal.')
    print('Private single-use MFA tickets for unenrolled staff (renewed for 24 hours):')
    print(json.dumps(tickets(),indent=2))
