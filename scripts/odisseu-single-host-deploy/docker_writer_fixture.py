"""Optional real Docker/PostgreSQL isolation lab; never production.
Uses only randomly named temporary resources bearing a unique fixture label.
Run on dedicated CI worker after installing/pulling reviewed test image.
"""
import os,subprocess,secrets,time,json
ID=secrets.token_hex(8);LABEL='odisseu.single-host-deploy.lab='+ID
IMAGE=os.environ.get('ODISSEU_LAB_POSTGRES_IMAGE','postgres:17-bookworm')
NET='odisseu-deploy-lab-net-'+ID;DB='odisseu-deploy-lab-db-'+ID;VOL='odisseu-deploy-lab-volume-'+ID
ADMIN=secrets.token_hex(24);PASSWORDS={role:secrets.token_hex(24) for role in ('prior','candidate')}
NAMES={r:'odisseu-deploy-lab-'+r+'-'+ID for r in PASSWORDS}
def docker(*args,check=True,input=None):
    return subprocess.run(['docker',*args],input=input,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=check,timeout=60)
def sql(command,db='postgres'):
    return docker('exec','-i',DB,'psql','-U','postgres','-d',db,'-v','ON_ERROR_STOP=1','-At',input=command.encode()).stdout.strip()
def db_role(r):
    return 'lab_'+r
def writer(r,statement):
    # Synthetic fixture capability; no stdout or secret is printed.
    return docker('exec','-i','-e','PGPASSWORD='+PASSWORDS[r],NAMES[r],'psql','-h',DB,'-U',db_role(r),'-d','postgres','-v','ON_ERROR_STOP=1','-At',input=statement.encode(),check=False)
def members(expected):
    info=json.loads(docker('network','inspect',NET).stdout)[0]
    assert info['Internal'] is True and info['Labels']['odisseu.single-host-deploy.lab']==ID
    assert {x['Name'] for x in (info.get('Containers') or {}).values()}==set(expected)
def fenced(r):
    role=db_role(r)
    sql(f"ALTER ROLE {role} NOLOGIN; SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='{role}';")
    assert sql(f"SELECT rolcanlogin::text || ':' || (SELECT count(*) FROM pg_stat_activity WHERE usename='{role}')::text FROM pg_roles WHERE rolname='{role}';")==b'false:0'
    assert writer(r,"INSERT INTO lab_events(value) VALUES ('forbidden');").returncode!=0
    docker('network','disconnect',NET,NAMES[r]);docker('stop',NAMES[r])
    s=json.loads(docker('inspect',NAMES[r]).stdout)[0];assert not s['State']['Running'] and all(m.get('Type')=='tmpfs' for m in s['Mounts']) and all(m.get('Name')!=VOL for m in s['Mounts'])
def activate(r):
    members([DB]);role=db_role(r)
    other=db_role('candidate' if r=='prior' else 'prior')
    assert sql(f"SELECT rolcanlogin FROM pg_roles WHERE rolname='{other}';")==b'f'
    docker('start',NAMES[r]);docker('network','connect',NET,NAMES[r])
    sql(f'ALTER ROLE {role} LOGIN;');members([DB,NAMES[r]])
    assert writer(r,'SELECT count(*) FROM lab_events;').returncode==0
def cleanup(kind,name,remove):
    r=docker(kind,'inspect',name,check=False)
    if r.returncode:return
    x=json.loads(r.stdout)[0];labels=x.get('Labels') or x.get('Config',{}).get('Labels') or {}
    assert labels.get('odisseu.single-host-deploy.lab')==ID
    docker(*remove,name,check=False)
def main():
    try:
      docker('image','inspect',IMAGE)
      docker('network','create','--internal','--label',LABEL,NET)
      docker('volume','create','--label',LABEL,VOL)
      docker('run','-d','--pull','never','--name',DB,'--label',LABEL,'--network',NET,'-e','POSTGRES_PASSWORD='+ADMIN,'--mount','source='+VOL+',target=/var/lib/postgresql/data',IMAGE)
      deadline=time.monotonic()+60
      while docker('exec',DB,'pg_isready','-U','postgres',check=False).returncode:
        assert time.monotonic()<deadline;time.sleep(.5)
      sql('CREATE TABLE lab_events(id SERIAL PRIMARY KEY,value TEXT NOT NULL);')
      for r,pw in PASSWORDS.items():
        role=db_role(r);sql(f"CREATE ROLE {role} NOLOGIN PASSWORD '{pw}'; GRANT CONNECT ON DATABASE postgres TO {role}; GRANT SELECT,INSERT ON lab_events TO {role}; GRANT USAGE,SELECT ON SEQUENCE lab_events_id_seq TO {role};")
        docker('create','--pull','never','--name',NAMES[r],'--label',LABEL,'--network','none','--read-only','--tmpfs','/var/lib/postgresql/data:rw,noexec,nosuid,size=8m','--cap-drop','ALL','--security-opt','no-new-privileges','--entrypoint','sleep',IMAGE,'3600')
      # Both capability/role and private network independently enforced.
      activate('prior');assert writer('prior',"INSERT INTO lab_events(value) VALUES ('prior');").returncode==0
      # Verify a real logical backup via independent restore, not just file SHA.
      dump=docker('exec',DB,'pg_dump','-U','postgres','-d','postgres','--data-only','--table=lab_events').stdout
      assert dump;sql('CREATE DATABASE lab_restore;');sql('CREATE TABLE lab_events(id SERIAL PRIMARY KEY,value TEXT NOT NULL);','lab_restore');sql(dump.decode(),'lab_restore')
      assert sql('SELECT count(*) FROM lab_events;','lab_restore')==b'1'
      fenced('prior');members([DB]);activate('candidate')
      assert writer('candidate',"INSERT INTO lab_events(value) VALUES ('candidate');").returncode==0
      fenced('candidate');members([DB]);activate('prior')
      assert writer('prior','SELECT count(*) FROM lab_events;').stdout.strip()==b'2'
      print('REAL_DOCKER_POSTGRES_CREDENTIAL_NETWORK_VOLUME_FENCE_BACKUP_AND_ROLLBACK_PASS')
    finally:
      for n in (*NAMES.values(),DB):cleanup('container',n,('rm','-f','-v'))
      cleanup('network',NET,('network','rm'));cleanup('volume',VOL,('volume','rm'))
if __name__=='__main__':main()
