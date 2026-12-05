#!/usr/bin/env python3
"""Double-click entry: reuse the authenticated local controller, or start it."""
import json
import os
import process_identity
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import Request, urlopen, ProxyHandler, build_opener

HERE=Path(__file__).resolve().parent
HOME=Path.home()
STATE=HOME/'Library/Application Support/GoldVMManager'
PORT=18765
CONTROLLER_VERSION='1.7.7'
OPENER=build_opener(ProxyHandler({}))


def running_info(*, required_version=None, required_star=False, required_debian=False, required_source=None):
    path=STATE/'server.json'
    if path.is_symlink() or not path.exists():return None
    try:
        s=path.stat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077:return None
        info=json.loads(path.read_text())
        if type(info) is not dict:return None
        if info.get('app')!='gold-vm-manager' or type(info.get('port')) is not int or info['port']!=PORT:return None
        if type(info.get('pid')) is not int or info['pid']<=1 or not isinstance(info.get('token'),str) or not info['token']:return None
        if not isinstance(info.get('instance'),str) or not info['instance']:return None
        os.kill(info['pid'],0)
        if required_source is not None:
            argv = process_identity.arguments(info['pid'])
            if argv[1:2] != [str(required_source / 'manager.py')]:return None
        base='http://127.0.0.1:'+str(PORT)
        # Handshake via /api/health + instance check so a stuck/unavailable Tart binary
        # never blocks launching the App or Debian control plane.
        req=Request(base+'/api/health',headers={'Origin':base})
        with OPENER.open(req,timeout=3) as response:data=json.load(response)
        if type(data) is not dict or data.get('ok') is not True:return None
        if data.get('app')!='gold-vm-manager' or data.get('instance')!=info['instance']:return None
        if required_version is not None and data.get('version') != required_version:return None
        if required_debian and not (isinstance(data.get('capabilities'), dict) and data['capabilities'].get('debian_vz') is True):return None
        if required_star:
            req=Request(base+'/api/project-star',headers={'Authorization':'Bearer '+info['token'],'Origin':base})
            with OPENER.open(req,timeout=3) as response:feature=json.load(response)
            if type(feature) is not dict or feature.get('ok') is not True or feature.get('repository')!='wbw20000/gold-vm-manager':return None
        return info
    except (OSError,ValueError,URLError):return None


def _port_conflict_message():
    base='http://127.0.0.1:'+str(PORT)
    try:
        req=Request(base+'/api/health',headers={'Origin':base})
        with OPENER.open(req,timeout=2) as response:data=json.load(response)
        if isinstance(data,dict) and data.get('app')=='gold-vm-manager':
            old_ver=data.get('version') or 'unknown'
            return (
                f'Port {PORT} is already in use by an older or mismatched Gold VM Manager controller '
                f'(version {old_ver}, expected {CONTROLLER_VERSION}); close it normally before using this version'
            )
    except (OSError,ValueError,URLError):
        pass
    return (
        f'Port {PORT} is already in use by another program (not Gold VM Manager); '
        'stop the conflicting local service before launching Gold VM Manager'
    )


def main():
    os.umask(0o077)
    if STATE.is_symlink():raise SystemExit('Refusing symlinked application state')
    STATE.mkdir(parents=True,mode=0o700,exist_ok=True)
    s=STATE.stat()
    if s.st_uid!=os.getuid() or s.st_mode&0o077:raise SystemExit('Application state must be private')
    info=running_info(required_version=CONTROLLER_VERSION,required_star=True,required_debian=True,required_source=HERE)
    if info is None:
        test=socket.socket()
        test.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        try:
            test.bind(('127.0.0.1',PORT))
        except OSError:
            raise SystemExit(_port_conflict_message())
        finally:test.close()
        logpath=STATE/'controller.log'
        if logpath.is_symlink():raise SystemExit('Unsafe controller log path')
        with logpath.open('a',encoding='utf-8') as log:
            env={'HOME':str(HOME),'PATH':'/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin',
                 'LANG':'en_US.UTF-8','PYTHONNOUSERSITE':'1','PYTHONDONTWRITEBYTECODE':'1'}
            subprocess.Popen(['/usr/bin/python3',str(HERE/'manager.py'),'--port',str(PORT)],
                             cwd=str(HERE),env=env,stdin=subprocess.DEVNULL,stdout=log,
                             stderr=subprocess.STDOUT,start_new_session=True,close_fds=True)
        deadline=time.monotonic()+12
        while time.monotonic()<deadline:
            info=running_info(required_version=CONTROLLER_VERSION,required_star=True,required_debian=True,required_source=HERE)
            if info:break
            time.sleep(.2)
        if info is None:raise SystemExit('Controller did not become ready; see private controller.log')
    url='http://127.0.0.1:'+str(PORT)+'/#token='+info['token']
    if '--emit-url' in sys.argv[1:]:
        # Only the native wrapper consumes this captured pipe; never write it to logs.
        print(url)
    else:
        subprocess.run(['/usr/bin/open','/Applications/Gold VM 管理器.app'],check=True)
        print('Opened native Gold VM Manager; no Terminal or external browser required')

if __name__=='__main__':main()
