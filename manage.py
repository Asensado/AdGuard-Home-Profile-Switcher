#!/usr/bin/env python3
"""Local root recovery. Stop the dashboard first; never changes AdGuard profiles."""
import argparse,hashlib,json,os,secrets,sqlite3,subprocess
from pathlib import Path
from security import password_hash

def reset_setup(config,state):
    if os.geteuid()!=0:raise ValueError('Root required.')
    result=subprocess.run(['systemctl','is-active','--quiet','adguard-profile-switcher'])
    if result.returncode==0:raise ValueError('Stop adguard-profile-switcher before resetting access.')
    path=Path(state)/'state.sqlite'
    if not path.is_file():raise ValueError('Existing state database required.')
    code=secrets.token_urlsafe(32)
    with sqlite3.connect(path) as db:
        db.execute('UPDATE security SET verifier=?,initial=1,bootstrap_digest=?,generation=generation+1 WHERE id=1',
                   (password_hash('password'),hashlib.sha256(code.encode()).hexdigest()))
        for table in ['sessions','remembered_master','admin_sessions','challenges']:
            # A setup interrupted before first service startup may only have security.
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():db.execute('DELETE FROM '+table)
    print('Access reset to guided setup. DNS profiles and timers were not changed.')
    print('One-time setup code — keep private:',code)
    print('Restart the service and open the /setup page. Active temporary restores pause until setup is completed.')

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--state',default='/var/lib/adguard-profile-switcher');parser.add_argument('command',choices=['reset-setup']);args=parser.parse_args()
    os.umask(0o077);reset_setup(None,args.state)
if __name__=='__main__':
    try:main()
    except ValueError as error:raise SystemExit(str(error))
