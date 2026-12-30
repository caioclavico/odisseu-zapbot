"""Read-only exact static systemd unit identity. A missing show field is
not proof of an empty override. Query typed D-Bus properties from the
exact loaded unit object; no service actions or arbitrary unit names.
"""
import re,pathlib,subprocess
from plan_contract import require
SERVICE='org.freedesktop.systemd1';MANAGER='/org/freedesktop/systemd1';OBJECT=re.compile(r'o "(/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+)"')
def call(args):
    return subprocess.check_output(args,stderr=subprocess.DEVNULL,timeout=20)
def static_unit(name,fragment,*,runner=call):
    require(re.fullmatch('[a-z0-9-]+\\.(?:service|timer)',name) and pathlib.Path(fragment).is_absolute() and pathlib.Path(fragment).name==name,'executor-unit-name')
    raw=runner(['/usr/bin/systemctl','show','--all',name,'-p','LoadState','-p','FragmentPath','-p','ActiveState','-p','SubState','-p','MainPID','-p','ExecStart'])
    rows=[x.split('=',1) for x in raw.decode('ascii').splitlines()];require(all(len(x)==2 for x in rows) and len({x[0] for x in rows})==len(rows),'executor-unit-properties')
    row=dict(rows);require(row.get('LoadState')=='loaded' and row.get('FragmentPath')==str(fragment) and row.get('ActiveState') in ('inactive','failed','active','activating','deactivating') and type(row.get('SubState')) is str,'executor-unit-loaded')
    obj=OBJECT.fullmatch(runner(['/usr/bin/busctl','call',SERVICE,MANAGER,SERVICE+'.Manager','GetUnit','s',name]).decode('ascii').strip());require(obj is not None,'executor-unit-object')
    path=obj.group(1)
    def prop(interface,name):
        return runner(['/usr/bin/busctl','get-property',SERVICE,path,SERVICE+'.'+interface,name]).decode('ascii').strip()
    # D-Bus typed array emptiness, not omitted systemctl show properties.
    require(prop('Unit','DropInPaths')=='as 0','executor-unit-drop-ins');row['DropInPaths']=''
    if name.endswith('.service'):
        require('ExecStart' in row and type(row.get('MainPID')) is str and row['MainPID'].isdigit(),'executor-service-start')
        for n in ('ExecStartPre','ExecStartPost'):
            empty=prop('Service',n);require(re.fullmatch(r'a\([^()\s]+\) 0',empty) is not None,'executor-service-extra-command');row[n]=''
        user=re.fullmatch(r's "([a-z0-9-]*)"',prop('Service','User'));require(user is not None,'executor-service-user');row['User']=user.group(1)
    else:
        target=re.fullmatch(r's "([a-z0-9-]+\.service)"',prop('Timer','Unit'));require(target is not None,'executor-timer-target');row['Unit']=target.group(1)
    return row
