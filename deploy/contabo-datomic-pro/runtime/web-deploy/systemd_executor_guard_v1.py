"""Read-only exact static systemd unit identity.
Inactive units can unload between separate D-Bus queries; prove effective
loaded configuration and exact single root-owned source fragment instead.
Omitted show fields are never affirmative override evidence.
"""
import re,pathlib,subprocess
from plan_contract import require
from preparation_bridge import read_exact
def call(args):return subprocess.check_output(args,stderr=subprocess.DEVNULL,timeout=20)
def source(raw):
    rows={};section=None
    for line in raw.decode('utf-8').splitlines():
        s=line.strip()
        if not s or s.startswith(('#',';')):continue
        require(not s.endswith('\\'),'executor-unit-continuation')
        if s.startswith('[') and s.endswith(']'):section=s[1:-1];continue
        require(section is not None and '=' in s,'executor-unit-source')
        k,v=s.split('=',1);rows.setdefault((section,k.strip()),[]).append(v.strip())
    return rows
def static_unit(name,fragment,*,runner=call,reader=None):
    require(re.fullmatch('[a-z0-9-]+\\.(?:service|timer)',name) and pathlib.Path(fragment).is_absolute() and pathlib.Path(fragment).name==name,'executor-unit-name')
    fragment=pathlib.Path(fragment);reader=reader or (lambda p:read_exact(p,0,0o644,16384));raw=reader(fragment)
    cat=runner(['/usr/bin/systemctl','cat','--no-pager',name])
    # Exact single fragment, not a missing DropInPaths property. Any
    # additional drop-in, generated replacement or source drift refuses.
    require(cat.rstrip(b'\n')==(b'# '+str(fragment).encode('ascii')+b'\n'+raw).rstrip(b'\n'),'executor-unit-drop-ins')
    state=runner(['/usr/bin/systemctl','show','--all',name,'-p','LoadState','-p','FragmentPath','-p','NeedDaemonReload','-p','DropInPaths','-p','ActiveState','-p','SubState','-p','MainPID','-p','ExecStart','-p','ExecStartPre','-p','ExecStartPost','-p','User','-p','Unit'])
    rows=[x.split('=',1) for x in state.decode('ascii').splitlines()];require(all(len(x)==2 for x in rows) and len({x[0] for x in rows})==len(rows),'executor-unit-properties')
    row=dict(rows);require(row.get('LoadState')=='loaded' and row.get('FragmentPath')==str(fragment) and row.get('NeedDaemonReload')=='no' and row.get('DropInPaths','')=='' and row.get('ActiveState') in ('inactive','failed','active','activating','deactivating') and type(row.get('SubState')) is str and reader(fragment)==raw,'executor-unit-loaded')
    config=source(raw);row['DropInPaths']=''
    if name.endswith('.service'):
        require('ExecStart' in row and type(row.get('MainPID')) is str and row['MainPID'].isdigit() and len(config.get(('Service','ExecStart'),[]))==1,'executor-service-start')
        for n in ('ExecCondition','ExecStartPre','ExecStartPost','ExecStop','ExecStopPost','ExecReload'):
            require(('Service',n) not in config and row.get(n,'')=='','executor-service-extra-command')
        row['ExecStartPre']=row['ExecStartPost']=''
        users=config.get(('Service','User'),['']);require(len(users)==1 and re.fullmatch('[a-z0-9-]*',users[0]) and row.get('User',users[0])==users[0],'executor-service-user');row['User']=users[0]
    else:
        targets=config.get(('Timer','Unit'),[name.removesuffix('.timer')+'.service']);require(len(targets)==1 and re.fullmatch('[a-z0-9-]+\\.service',targets[0]) and row.get('Unit',targets[0])==targets[0],'executor-timer-target');row['Unit']=targets[0]
    return row
