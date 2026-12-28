#!/bin/bash
set -euo pipefail
export LC_ALL=C
image=odisseu-mtls-proof:local-v1
root=$(cd "$(dirname "$0")" && pwd)
docker build --pull=false -t "$image" "$root" >/dev/null
tag="odisseu-mtls-local-$(date +%s)-$$"
tmp=$(mktemp -d ${TMPDIR:-/tmp}/odisseu-mtls-proof.XXXXXXXX)
chmod 700 "$tmp"
ids=()
network=
cleanup() {
 for id in "${ids[@]}"; do
  if [[ "$(docker inspect -f '{{index .Config.Labels "odisseu.mtls.proof"}}' "$id" 2>/dev/null || true)" == "$tag" ]]; then docker rm -f "$id" >/dev/null 2>&1 || true; fi
 done
 if [[ -n "$network" ]] && [[ "$(docker network inspect -f '{{index .Labels "odisseu.mtls.proof"}}' "$network" 2>/dev/null || true)" == "$tag" ]]; then docker network rm "$network" >/dev/null 2>&1 || true; fi
 # Only ephemeral synthetic certificates in this newly allocated temp directory.
 rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir "$tmp"/{issuer,server,client,attacker}
docker run --rm --network none --label "odisseu.mtls.proof=$tag" -v "$tmp:/fixture" "$image" sh -ec '
cd /fixture; umask 077
openssl req -x509 -newkey rsa:2048 -nodes -keyout issuer/ca.key -out issuer/ca.pem -days 1 -subj /CN=ProofCA -addext basicConstraints=critical,CA:TRUE >/dev/null 2>&1
leaf() {
 dir=$1; name=$2; purpose=$3
 openssl req -newkey rsa:2048 -nodes -keyout "$dir/key.pem" -out "$dir/request.pem" -subj "/CN=$name" >/dev/null 2>&1
 printf "subjectAltName=DNS:%s\nextendedKeyUsage=%s\nkeyUsage=digitalSignature,keyEncipherment\n" "$name" "$purpose" > "$dir/ext"
 openssl x509 -req -in "$dir/request.pem" -CA issuer/ca.pem -CAkey issuer/ca.key -CAcreateserial -out "$dir/cert.pem" -days 1 -extfile "$dir/ext" >/dev/null 2>&1
 cp issuer/ca.pem "$dir/ca.pem"; chmod 444 "$dir/"*.pem
}
leaf server odisseu-peer-tunnel serverAuth
leaf client odisseu-writer clientAuth
leaf attacker wrong-writer clientAuth
chmod 755 server client attacker
'
cat > "$tmp/server/stunnel.conf" <<'EOF'
foreground = yes
pid =
debug = 4
[peer-tls]
client = no
accept = 0.0.0.0:8443
connect = 127.0.0.1:8998
cert = /fixture/cert.pem
key = /fixture/key.pem
CAfile = /fixture/ca.pem
verifyChain = yes
checkHost = odisseu-writer
sslVersionMin = TLSv1.3
EOF
cat > "$tmp/client/stunnel.conf" <<'EOF'
foreground = yes
pid =
debug = 4
[writer-tls]
client = yes
accept = 127.0.0.1:8998
connect = odisseu-peer-tunnel:8443
cert = /fixture/cert.pem
key = /fixture/key.pem
CAfile = /fixture/ca.pem
verifyChain = yes
checkHost = odisseu-peer-tunnel
sslVersionMin = TLSv1.3
EOF
sed 's/accept = 127.0.0.1:8998/accept = 127.0.0.1:8999/;s/checkHost = odisseu-peer-tunnel/checkHost = wrong-server/' "$tmp/client/stunnel.conf" > "$tmp/client/wrong-host.conf"
cat > "$tmp/server/backend.py" <<'PY'
import socketserver
class Echo(socketserver.StreamRequestHandler):
 def handle(self):
  if self.rfile.readline(128)==b"fixture\n":self.wfile.write(b"PROOF_ECHO\n")
with socketserver.ThreadingTCPServer(("127.0.0.1",8998),Echo) as s:s.serve_forever()
PY
chmod 444 "$tmp"/{server,client}/*.conf "$tmp/server/backend.py"
network=$(docker network create --internal --label "odisseu.mtls.proof=$tag" "$tag")
server=$(docker create --network "$network" --network-alias odisseu-peer-tunnel --label "odisseu.mtls.proof=$tag" --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 10001:10001 --tmpfs /tmp --mount "type=bind,src=$tmp/server,dst=/fixture,readonly" "$image" sh -ec 'python3 /fixture/backend.py & exec stunnel /fixture/stunnel.conf')
ids+=("$server");docker start "$server" >/dev/null
client=$(docker create --network "$network" --network-alias odisseu-writer --label "odisseu.mtls.proof=$tag" --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 10001:10001 --tmpfs /tmp --mount "type=bind,src=$tmp/client,dst=/fixture,readonly" "$image" sh -ec 'stunnel /fixture/wrong-host.conf & exec stunnel /fixture/stunnel.conf')
ids+=("$client");docker start "$client" >/dev/null
docker exec "$client" python3 -c 'import socket,time
for _ in range(30):
 try:
  with socket.create_connection(("127.0.0.1",8998),timeout=2) as s:
   s.sendall(b"fixture\n"); assert s.recv(128)==b"PROOF_ECHO\n"
  print("MTLS_VALID_CLIENT_SERVER_PASS"); break
 except (OSError,AssertionError): time.sleep(.5)
else: raise RuntimeError("valid tunnel unavailable")
try:
 with socket.create_connection(("127.0.0.1",8999),timeout=3) as s:
  s.sendall(b"fixture\n"); assert s.recv(128)!=b"PROOF_ECHO\n"
except OSError: pass
print("MTLS_WRONG_SERVER_HOSTNAME_REFUSED")
for host in ("odisseu-peer-tunnel",):
 try:
  with socket.create_connection((host,8998),timeout=3): raise RuntimeError("backend exposed")
 except OSError: pass
print("MTLS_DIRECT_BACKEND_UNREACHABLE")'
docker run --rm --network "$network" --label "odisseu.mtls.proof=$tag" --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 10001:10001 --mount "type=bind,src=$tmp/attacker,dst=/fixture,readonly" "$image" python3 -c 'import socket,ssl
for case in ("no-client-cert","wrong-client-identity"):
 ctx=ssl.create_default_context(cafile="/fixture/ca.pem")
 if case=="wrong-client-identity":ctx.load_cert_chain("/fixture/cert.pem","/fixture/key.pem")
 try:
  with socket.create_connection(("odisseu-peer-tunnel",8443),timeout=3) as raw:
   with ctx.wrap_socket(raw,server_hostname="odisseu-peer-tunnel") as s:
    s.sendall(b"fixture\n")
    if s.recv(128)==b"PROOF_ECHO\n":raise RuntimeError("unauthorized forwarded")
 except (OSError,ssl.SSLError):pass
 print("MTLS_REFUSED",case)
try:
 with socket.create_connection(("odisseu-writer",8998),timeout=3):raise RuntimeError("client loopback exposed")
except OSError:pass
print("MTLS_CLIENT_LOOPBACK_UNREACHABLE")'
[[ "$(docker network inspect -f '{{.Internal}}' "$network")" == true ]]
[[ -z "$(docker port "$server")" && -z "$(docker port "$client")" ]]
echo MTLS_SYNTHETIC_TRANSPORT_PASS_NO_RELEASE
