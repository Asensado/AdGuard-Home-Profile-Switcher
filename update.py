#!/usr/bin/env python3
"""Experimental, root-console-only 0.1.0 ↔ 0.1.1 update/rollback. Never downloads code."""
import argparse,ast,contextlib,fcntl,hashlib,http.client,json,os,pwd,shutil,signal,socket,sqlite3,ssl,stat,subprocess,sys,tempfile,time,urllib.parse
from pathlib import Path

APP=Path('/opt/adguard-profile-switcher')
CONFIG=Path('/etc/adguard-profile-switcher')
STATE=Path('/var/lib/adguard-profile-switcher')
BACKUPS=Path('/var/backups/adguard-profile-switcher')
UNIT='adguard-profile-switcher.service'
USER='adguard-profile-switcher'
VERSIONS={'0.1.0','0.1.1'}
RUNTIME=('dashboard.py','quality_of_life.py','security.py','version.py','tls_support.py','configure.py','manage.py','update.py','RELEASE.json')
MAX_FILE=2_000_000

class Unsafe(ValueError): pass

def trusted(path,uid=0,directory=False):
    """Reject links, writable/unowned paths and insecure parent directories."""
    path=Path(path).absolute()
    for p in [path,*path.parents]:
        st=p.lstat()
        if stat.S_ISLNK(st.st_mode) or st.st_uid!=uid or st.st_mode&0o022:
            raise Unsafe('Untrusted owner, symlink or writable path: '+str(p))
    if directory and not path.is_dir():raise Unsafe('Expected directory: '+str(path))
    if not directory and not path.is_file():raise Unsafe('Expected regular file: '+str(path))
    return path

def code_files(root):
    root=trusted(root,directory=True);files={}
    for p in sorted(root.rglob('*')):
        if '__pycache__' in p.relative_to(root).parts:continue
        trusted(p,directory=p.is_dir())
        if p.is_file():
            if p.stat().st_size>MAX_FILE:raise Unsafe('Application file exceeds limit.')
            files[str(p.relative_to(root))]=hashlib.sha256(p.read_bytes()).hexdigest()
    if not files or len(files)>100:raise Unsafe('Unexpected application layout.')
    return files

def read_version(root):
    trusted(root/'version.py')
    for node in ast.parse((root/'version.py').read_text()).body:
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='VERSION' for t in node.targets):
            value=ast.literal_eval(node.value)
            if value in VERSIONS:return value
    raise Unsafe('This updater supports only versions 0.1.0 and 0.1.1; use a future reviewed migration tool for other versions.')

def candidate(source):
    """Copy only an explicit runtime allowlist; reject source links before resolving."""
    source=trusted(source,directory=True)
    release=json.loads(trusted(source/'RELEASE.json').read_text())
    if release.get('version')!='0.1.1' or release.get('tag')!='v0.1.1':raise Unsafe('Expected reviewed 0.1.1 source checkout.')
    files=[trusted(source/name) for name in RUNTIME]
    static=trusted(source/'static',directory=True)
    for p in sorted(static.iterdir()):
        trusted(p)
        if p.suffix not in {'.html','.js','.css','.woff2','.txt'}:raise Unsafe('Unexpected static asset.')
        files.append(p)
    if len(files)>80 or any(p.stat().st_size>MAX_FILE for p in files):raise Unsafe('Unexpected source size.')
    # Compile syntax without executing source as root.
    for p in files:
        if p.suffix=='.py':compile(p.read_bytes(),str(p),'exec')
    if read_version(source)!='0.1.1':raise Unsafe('Version metadata mismatch.')
    return {str(p.relative_to(source)):p for p in files}

def write_json(path,value):
    with path.open('x') as f:
        json.dump(value,f,indent=2);f.flush();os.fsync(f.fileno())
    path.chmod(0o600)

def durable_tree(root):
    for p in root.rglob('*'):
        if p.is_file() and not p.is_symlink():
            with p.open('rb') as f:os.fsync(f.fileno())
    for p in [*sorted((p for p in root.rglob('*') if p.is_dir()),reverse=True),root]:
        fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)

def control(action):
    return subprocess.run(['/usr/bin/systemctl',action,UNIT],check=True,timeout=40,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def active():
    return subprocess.run(['/usr/bin/systemctl','is-active','--quiet',UNIT],timeout=10).returncode==0

def verified_unit(source=None):
    fragment=subprocess.check_output(['/usr/bin/systemctl','show',UNIT,'--property=FragmentPath','--value'],text=True,timeout=10).strip()
    unit=trusted(Path('/etc/systemd/system')/UNIT)
    if fragment!=str(unit):raise Unsafe('Custom service location requires manual maintenance.')
    if source is not None and unit.read_bytes()!=trusted(source/'deploy'/UNIT).read_bytes():raise Unsafe('Service unit changed; manual maintenance required.')
    dropins=subprocess.check_output(['/usr/bin/systemctl','show',UNIT,'--property=DropInPaths','--value'],text=True,timeout=10).strip()
    if dropins:raise Unsafe('Service overrides require manual maintenance.')
    return unit

def health(config,version):
    """Connect to the configured IP, verify TLS against configured trust and hostname."""
    origin=urllib.parse.urlsplit(config['origin']);ip=config['listen_ip'];port=config['port']
    class NativeHTTPS(http.client.HTTPConnection):
        def connect(self):
            raw=socket.create_connection((ip,port),timeout=3)
            context=ssl.create_default_context(cafile=config['tls_cert'])
            context.minimum_version=ssl.TLSVersion.TLSv1_2
            self.sock=context.wrap_socket(raw,server_hostname=origin.hostname)
    conn=(NativeHTTPS if origin.scheme=='https' else http.client.HTTPConnection)(ip,port,timeout=3)
    try:
        conn.request('GET','/api/health' if version=='0.1.1' else '/',headers={'Host':origin.netloc})
        response=conn.getresponse();body=response.read(65537)
        if len(body)>65536:return False
        if version=='0.1.1':return response.status==200 and json.loads(body)=={'version':version,'status':'running'}
        # Old release has no health endpoint. Exact unit is verified, listener and TLS
        # must answer; infrastructure source-IP exclusions can correctly return 403.
        return response.status in (200,403) and (response.status==403 or b'0.1.0' in body)
    finally:conn.close()

def wait_healthy(config,version):
    deadline=time.monotonic()+25
    while time.monotonic()<deadline:
        try:
            if active() and health(config,version):return
        except (OSError,ValueError,http.client.HTTPException):pass
        time.sleep(.5)
    raise Unsafe('Dashboard restart health check failed.')

def preflight(stage,config):
    """Run reviewed candidate as the service user on a disposable state copy only."""
    account=pwd.getpwnam(USER)
    with tempfile.TemporaryDirectory(prefix='profile-switcher-check-',dir='/var/lib') as temp:
        test=Path(temp);test.chmod(0o700);os.chown(test,account.pw_uid,account.pw_gid)
        if (STATE/'state.sqlite').exists():
            shutil.copy2(STATE/'state.sqlite',test/'state.sqlite');os.chown(test/'state.sqlite',account.pw_uid,account.pw_gid)
        cmd=['/usr/sbin/runuser','-u',USER,'--','/usr/bin/python3','-B']
        subprocess.run([*cmd,str(stage/'dashboard.py'),'--state',str(test),'check'],check=True,timeout=35,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd=stage,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','PYTHONDONTWRITEBYTECODE':'1'})
        if urllib.parse.urlsplit(config['origin']).scheme=='https':
            subprocess.run([*cmd,'-c',"import json; from tls_support import load_context; load_context(json.load(open('/etc/adguard-profile-switcher/config.json')))"],check=True,timeout=15,cwd=stage,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'})

def clear_permissions():
    # Revoke instead of restoring older authentication state; retain profiles/timers/history.
    with contextlib.closing(sqlite3.connect(STATE/'state.sqlite')) as db, db:
        if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise Unsafe('State database failed its integrity check.')
        for table in ('admin_sessions','remembered_master','sessions','challenges'):db.execute('DELETE FROM '+table)

def deploy(files,config,old_version,new_version,source=None,rollback_of=None):
    trusted(APP,directory=True);original=code_files(APP);unit=verified_unit(source)
    if not active():raise Unsafe('The dashboard must be running before an update; repair it manually first.')
    trusted(BACKUPS,directory=True)
    size=sum(p.stat().st_size for p in APP.rglob('*') if p.is_file())+sum(p.stat().st_size for p in STATE.rglob('*') if p.is_file())
    if shutil.disk_usage(APP.parent).free<3*size+64*1024*1024 or shutil.disk_usage(BACKUPS).free<3*size+64*1024*1024:raise Unsafe('Insufficient free disk space for backup and rollback.')
    stamp=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'-'+os.urandom(4).hex()
    backup=BACKUPS/stamp;backup.mkdir(mode=0o700)
    stage=Path(tempfile.mkdtemp(prefix='.profile-switcher-stage-',dir=APP.parent));stage.chmod(0o755)
    old=APP.with_name('.profile-switcher-previous-'+stamp)
    stopped=False;swapped=False
    try:
        for relative,p in files.items():
            dst=stage/relative;dst.parent.mkdir(parents=True,exist_ok=True);dst.parent.chmod(0o755);shutil.copyfile(p,dst);dst.chmod(0o644)
        staged=code_files(stage)
        write_json(backup/'transaction.json',dict(from_version=old_version,to_version=new_version,rollback_of=rollback_of,previous_path=str(old),stage_path=str(stage),phase='prepared'))
        stopped=True;control('stop')
        if active():raise Unsafe('Dashboard did not stop.')
        if code_files(APP)!=original:raise Unsafe('Installed files changed during preparation.')
        # Backup while stopped. Never follow links in private state/config.
        for root in (CONFIG,STATE):
            for p in [root,*root.rglob('*')]:
                if p.is_symlink() or not (p.is_file() or p.is_dir()):raise Unsafe('Private backup contains a link or special file; manual review required.')
        shutil.copytree(APP,backup/'app',symlinks=True,ignore=shutil.ignore_patterns('__pycache__'))
        shutil.copytree(CONFIG,backup/'config',symlinks=True)
        shutil.copytree(STATE,backup/'state',symlinks=True)
        shutil.copy2(unit,backup/UNIT)
        write_json(backup/'manifest.json',dict(version=old_version,files=original))
        durable_tree(backup)
        clear_permissions()
        preflight(stage,config)
        if code_files(stage)!=staged:raise Unsafe('Candidate files changed during checks.')
        durable_tree(stage)
        os.rename(APP,old)
        try:os.rename(stage,APP)
        except BaseException:os.rename(old,APP);raise
        swapped=True
        parent_fd=os.open(APP.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(parent_fd)
        finally:os.close(parent_fd)
        control('start');wait_healthy(config,new_version)
        write_json(backup/'complete.json',dict(version=new_version,previous_version=old_version))
        print('Update verified. Private backup:',backup)
        print('Browser/admin permissions revoked. Open the dashboard and verify your device.')
        if new_version=='0.1.1':print('Rollback dry run: python3 /opt/adguard-profile-switcher/update.py --rollback '+stamp)
        else:print('To return to 0.1.1, use --source with the reviewed checkout and start with a dry run.')
    except BaseException:
        if stopped:
            try:
                control('stop')
                if swapped:
                    failed=APP.with_name('.profile-switcher-failed-'+stamp);os.rename(APP,failed);os.rename(old,APP)
                control('start');wait_healthy(config,old_version)
                print('Previous dashboard code restored and responding. Current device/security state was preserved.',file=sys.stderr)
            except BaseException:
                print('URGENT: dashboard recovery needs administrator review. AdGuard was not stopped. Private transaction: '+str(backup),file=sys.stderr)
        raise
    finally:
        if stage.exists():shutil.rmtree(stage)
    # Keep original backup and previous code; no automatic backup deletion.


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    choice=parser.add_mutually_exclusive_group(required=True);choice.add_argument('--source',type=Path);choice.add_argument('--rollback',metavar='BACKUP_ID')
    parser.add_argument('--apply',action='store_true');parser.add_argument('--confirm-version',default='')
    args=parser.parse_args()
    if os.geteuid()!=0:raise Unsafe('Run in the AdGuard container root console, from a reviewed source checkout.')
    os.umask(0o077)
    def interrupted(*args):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupted)
    # Fixed root-only lock; no web trigger, URLs, shell evaluation or downloads.
    fd=os.open('/run/adguard-profile-switcher-update.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        old=read_version(APP);trusted(CONFIG,directory=True);config=json.loads(trusted(CONFIG/'config.json').read_text());verified_unit(args.source)
        if args.source:
            files=candidate(args.source);new='0.1.1'
            if old!='0.1.0':raise Unsafe('This migration requires installed 0.1.0; no same-version overwrite or downgrade.')
        else:
            if not args.rollback or not __import__('re').fullmatch(r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',args.rollback):raise Unsafe('Use a backup ID printed by this tool.')
            backup=trusted(BACKUPS/args.rollback,directory=True);manifest=json.loads(trusted(backup/'manifest.json').read_text());new=manifest['version']
            if old!='0.1.1' or new!='0.1.0':raise Unsafe('Only the reviewed 0.1.1 → 0.1.0 code rollback is supported.')
            if code_files(backup/'app')!=manifest['files']:raise Unsafe('Backup code checksum mismatch.')
            if (backup/UNIT).read_bytes()!=verified_unit().read_bytes():raise Unsafe('Service unit differs from backup.')
            files={p:backup/'app'/p for p in manifest['files']}
        print('Plan:',old,'→',new,'· dashboard only · configuration and current database preserved')
        print('Private code/config/state backup; candidate read-only checks; health check and automatic code rollback on failure.')
        if not args.apply:
            print('Dry run only. Review docs/UPDATING.md, then add --apply --confirm-version '+new);return
        if args.confirm_version!=new:raise Unsafe('Explicit --confirm-version '+new+' is required.')
        # Backup root must itself be private, trusted and outside app/state trees.
        if not BACKUPS.exists():BACKUPS.mkdir(parents=True,mode=0o700)
        if stat.S_IMODE(BACKUPS.stat().st_mode)!=0o700:raise Unsafe('Backup directory must have mode 0700.')
        deploy(files,config,old,new,source=args.source,rollback_of=args.rollback)

if __name__=='__main__':
    try:main()
    except Unsafe as error:
        print('Update refused: '+str(error),file=sys.stderr)
        sys.exit(1)
    except (Exception,KeyboardInterrupt):
        print('Update stopped. Review the plan, private backup/transaction, permissions, disk space and local service logs. No credentials printed. AdGuard DNS/DHCP was not restarted.',file=sys.stderr)
        sys.exit(1)
