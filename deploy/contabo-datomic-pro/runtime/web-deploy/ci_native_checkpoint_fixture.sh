#!/bin/bash
# Inside disposable network-none CI fixture container only.
set -euo pipefail
umask 077
# Entire environment is synthetic and network-none; static phase + bounded
# exception classification is safe and aids diagnosis without fixture rows.
stage=init
diagnose() {
  local rc=$?
  if [[ $rc != 0 ]]; then
    echo "SYNTHETIC_NATIVE_FIXTURE_REFUSED phase=$stage rc=$rc"
    for f in /proof/init.log /proof/start.log /proof/data/postgres.log /proof/role.log /proof/native/tx.log /proof/native/seed.log /proof/native/checkpoint.log; do
      if [[ -f $f ]]; then
        echo "FIXTURE_LOG $(basename "$f")"
        grep -E 'Error|ERROR|FATAL|Exception|refused|REFUSED|denied|not found|invalid|failed|Syntax error|Unable|Cannot|Could not|could not|No such' "$f" | tail -8 || true
      fi
    done
  fi
  gosu postgres pg_ctl -D /proof/data -m immediate -w stop >/dev/null 2>&1 || true
  exit "$rc"
}
trap diagnose EXIT
[[ "$1" == synthetic-only-no-production && -d /out && -d /fixture-code ]]
mkdir -p /proof/data /proof/socket /proof/native
chmod 711 /proof
chown postgres:postgres /proof/data /proof/socket
chown 10001:10001 /proof/native
chmod 700 /proof/data /proof/socket /proof/native
gosu postgres initdb -D /proof/data -A trust --no-locale --encoding=UTF8 >/proof/init.log 2>&1
gosu postgres pg_ctl -D /proof/data -l /proof/data/postgres.log -o "-c listen_addresses=127.0.0.1 -k /proof/socket -c shared_buffers=64MB -c max_connections=20" -w start >/proof/start.log 2>&1
stage=role
createdb -h /proof/socket -U postgres proofdb
psql -X -qAt -v ON_ERROR_STOP=1 -h /proof/socket -U postgres -d proofdb -c 'CREATE TABLE public.datomic_kvs (id text NOT NULL PRIMARY KEY, rev integer, map text, val bytea); CREATE ROLE datomic_proof_seed LOGIN; GRANT SELECT,INSERT,UPDATE,DELETE ON public.datomic_kvs TO datomic_proof_seed; CREATE ROLE datomic_proof_observer LOGIN; GRANT SELECT ON public.datomic_kvs TO datomic_proof_observer; ALTER ROLE datomic_proof_observer SET default_transaction_read_only=on' >/proof/role.log 2>&1
stage=transactor
cat >/proof/native/tx.properties <<PROPS
protocol=sql
host=127.0.0.1
port=4334
sql-url=jdbc:postgresql://127.0.0.1:5432/proofdb?sslmode=disable
sql-user=datomic_proof_seed
sql-password=synthetic-local-only
sql-driver-class=org.postgresql.Driver
sql-validation-query=select 1
encrypt-channel=true
memory-index-threshold=32m
memory-index-max=128m
object-cache-max=128m
data-dir=/proof/native/data
log-dir=/proof/native/log
PROPS
chown 10001:10001 /proof/native/tx.properties
cd /opt/datomic
gosu 10001:10001 bin/transactor -Xms256m -Xmx768m /proof/native/tx.properties >/proof/native/tx.log 2>&1 &
tx=$!
for ((i=0;i<90;i++)); do if timeout 2 bash -c '</dev/tcp/127.0.0.1/4334' >/dev/null 2>&1; then break; fi; kill -0 "$tx"; sleep 1; done
timeout 2 bash -c '</dev/tcp/127.0.0.1/4334' >/dev/null 2>&1
stage=seed
cp=$(bin/classpath)
gosu 10001:10001 env HOME=/proof/native java -Xmx768m --enable-native-access=ALL-UNNAMED -cp "$cp" clojure.main -i /fixture-code/native_checkpoint_kernel.clj -i /fixture-code/native_checkpoint_observer.clj /fixture-code/native_checkpoint_seed_fixture.clj >/proof/native/seed.log 2>&1
stage=stop-transactor
kill -TERM "$tx"; wait "$tx" || true
stage=source-observe
gosu 10001:10001 env HOME=/proof/native ODISSEU_NATIVE_CLONE_ONLY=true java -Xmx768m --enable-native-access=ALL-UNNAMED -cp "$cp" clojure.main -i /fixture-code/native_checkpoint_kernel.clj /fixture-code/native_checkpoint_observer.clj isolated-clone-only-v1 >/proof/native/checkpoint.log 2>&1
grep -E '^NATIVE_CHECKPOINT_DB (pokemon|platform) ' /proof/native/checkpoint.log > /out/source.txt
grep -Fx 'EXACT_NATIVE_DATOMIC_CLONE_PROBE_NO_RELEASE' /proof/native/checkpoint.log >/dev/null
stage=dump
pg_dump --format=custom --no-owner --no-acl --table=public.datomic_kvs -h /proof/socket -U postgres -d proofdb > /out/snapshot.dump
psql -X -qAt -v ON_ERROR_STOP=1 -h /proof/socket -U postgres -d proofdb -c "SELECT count(*)::text||' '||encode(sha256(convert_to(coalesce(string_agg(encode(sha256(convert_to(jsonb_build_array(id,rev,map,encode(sha256(val),'hex'))::text,'UTF8')),'hex'),'' ORDER BY id COLLATE \"C\"),''),'UTF8')),'hex') FROM public.datomic_kvs;" > /out/kvs.txt
psql -X -qAt -v ON_ERROR_STOP=1 -h /proof/socket -U postgres -d proofdb -c "SELECT pg_total_relation_size('public.datomic_kvs')" > /out/relation.txt
echo SYNTHETIC_NATIVE_SOURCE_WITH_HISTORY_PASS
