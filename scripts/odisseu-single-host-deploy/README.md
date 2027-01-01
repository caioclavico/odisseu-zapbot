# Odisseu: deploy de um único host — laboratório, não instalado

Objetivo: uma aprovação do artefato imutável, uma transação local persistente e um
resultado auditável. O painel acompanha a operação; uma falha do painel, rede
externa ou transporte não deve parar um runtime já admitido localmente. O
orquestrador não concede a si mesmo autorização de publicar.

## Fluxo proposto

1. Preparar automaticamente, enquanto a versão anterior ainda está servindo,
   o artefato oficial e a imagem imutável. Validar origem/proveniência CI, os
   slots exatos, a imagem base e os limites de escopo. Mostrar plano e SHA.
2. Uma autorização do proprietário vincula a operação, host previamente
   inscrito, versão anterior, imagem candidata, artefato e política de schema.
   O host verifica a assinatura e registra claim local, uma única vez,
   dentro da validade. Depois do claim o próprio host conduz a transação.
3. Drenar o escritor atual e verificar zero transações pendentes/falhas.
4. Verificar o checkpoint nativo real e o backup, inclusive restauração
   independente; preservar identidade e bases, sem sobrescrever uma base ativa.
5. Fencer versão anterior: escritor/Node realmente parados, rede privada
   desconectada, acesso à credencial e volume indisponíveis, nenhuma autoridade
   simultânea. Não basta adquirir o lock.
6. Preparar holder candidato sem acesso. Conceder acesso exclusivo somente
   depois da comprovação anterior. Iniciar o candidato e consultar a saúde
   dentro de uma janela limitada: HTTP 503 é startup, não READY nem falha
   imediata; outros erros permanentes recusam. READY exige Node/WhatsApp,
   escritor exclusivo e bases reais verificadas.
7. Resultado assinado READY ou rollback comprovado; caso ambíguo, recusado e
   preservado. Rollback não substitui banco por cópia antiga: só reabre a
   versão conhecida se o candidato estiver efetivamente isolado e o schema
   atual for compatível. Não há rollback automático que perca transações.

## Contrato e persistência

`contract.py` valida plano, Ed25519 com domínio distinto para autorização e
evento, hashes exatos e resultado terminal. `journal.py` usa lock exclusivo
local por host, diretório privado, eventos imutáveis numerados e encadeados,
fsync e publicação atômica. Intents são anteriores aos efeitos. Uma retomada
reconcilia postcondições reais e não repete mutações ambíguas. Apenas etapas
explicitamente seguras podem ser refeitas se comprovadamente ausentes.
A autorização expirada **sem claim** não pode ser usada. Uma operação
com claim durável não depende de nova assinatura de Site ou heartbeat.
Resultado recusado bloqueia outra geração até uma revisão segura; não se
reseta journal para liberar uma operação. A telemetria de estado atual é
separada do resultado histórico.

Eventos não contêm tokens, paths arbitrários ou comandos vindos do painel.
O painel autentica/enfileira autorização e recebe eventos assinados; não
executa o Docker, não aprova automaticamente, e não decide que writer pode
servir. A chave de inscrição estável não precisa rodar a cada release.

## Evidência real atual (laboratório)

- `linux_fixture.py`: workers kernel Linux reais em namespaces de usuário,
  mount, PID e rede; a base SQLite fica mascarada por tmpfs sem acessibilidade
  e capabilities removidas. Teste tenta conectar ao servidor loopback do host
  e confirma isolamento. Um socketpair Unix herdado é a única capacidade de
  escrita, revogada após parada da versão anterior. Backup e restauração
  SQLite reais independentes; não é Datomic nem WhatsApp.
- Testes de startup 503, sucesso, rollback por erro 500, negação de escrita
  do holder antigo, rejeição de schema incompatível, autorização expirada e
  assinatura adulterada; SIGKILL real após intent persistido, concorrência
  bloqueada e reobservação sem replay de uma ativação real após interrupção
  simulada do orquestrador. A fixture não simula a recuperação de todo host
  real após desligamento; seu broker tem vida própria no teste.
- `admission_bridge.py`: reutiliza os validadores reais do repositório
  `node_successor_v2`, `github_node_provenance_v2`, `candidate_builder` e
  `lifecycle_v2`; primeira versão **Node-only**, sem trocar schema ou writer.
  A fonte antiga, slots e artefato precisam casar exatamente. A prova da
  imagem deve vir de prebuild local confiável; a integração com o runtime
  real ainda não está implementada.
- `docker_writer_fixture.py`: ensaio adicional preparado para CI usando
  PostgreSQL e redes/roles/Docker reais exclusivos, com backup/restore
  independente. Não executado neste ambiente, pois Docker não está disponível.
  Workflow manual apenas, sem publicação de aplicação ou alteração em produção.

## Migração real (bloqueada até homologação; nenhuma mudança atual)

Não instalar esta pasta como executor, não substituir os controles de 0.24.5
e não retomar timers antigos. A única autoridade atual é a já instalada e
comprovada no VPS. O caso atual de recuperação local tem journal separado do
ticket histórico do painel: conservar ambos, nunca forjar ACK daquele ticket.

1. Primeiro, provar estabilidade da versão anterior corrigida e inventariar
   em revisão independente o estado raiz assinado existente, backups,
   credenciais/roles, volumes e histórico. O painel histórico segue intacto.
2. Implementar adapter concreto root-owned, sem callbacks escolhidos pelo
   ticket: reutilizar as provas nativas Datomic (`Host.scan`,
   `native_checkpoint_v2`), verificação de origem e imagem e guards existentes
   (`Host.context/source/verify_frozen`, `root_node_controls_v2`,
   `node_readmit_staged_v2`). A migração de autoridade precisa ser uma única
   operação assinada de manutenção separada, não uma nova etapa por release.
   Atestar a identidade local inicial, a cadeia antiga e a chave pública
   estável. Não reutilizar heartbeat antigo para aprovar novos ingressos.
3. Garantia de exclusividade real: a rede privada de storage continua
   acessível somente a PostgreSQL/transactor; não expor storage externamente.
   O caminho de escrita da aplicação passa pelo túnel/credencial mTLS
   exatos; conferir membership integral das redes e impedir que holder
   antigo tenha caminho ao writer ou bind de credenciais/sessão. Separar
   credenciais readonly do peer/native-reader; writer anterior deve estar
   parado e desconectado, e a montagem de credencial/volume só admitida ao
   holder ativo. Implementar revogação de capacidade local verificável na
   fronteira efetiva de escrita e confirmar que tentativas de outro processo
   falham. Lock sozinho não é controle de dados. Não compartilhar sessão
   Chromium ou papel de escrita entre dois holders.
4. Isolar controle local da disponibilidade do Site: a autoridade local
   verifica topologia/credenciais/identidades no momento da mudança e nas
   transições do ciclo de vida. O runtime já admitido não precisa de renovação
   externa por release. Desacoplar o testemunho periódico de observação
   **somente após provar** fencing local equivalente, incluindo reinício do
   host, worker órfão, armazenamento indisponível e tentativa real de duas
   escritas simultâneas. Enquanto isto não for provado, os guards existentes
   permanecem obrigatórios; não remover expiração ou ignorar ausência de frame.
5. Executar homologação real Linux/systemd/Docker de oito holders com
   Datomic/PG/backup, mTLS, sessão descartável (sem usuários), falhas de processo
   e reboot, credencial antiga negada, 503/READY/rollback e queda do painel.
   Verificar source/manifest fechado, assinatura de CI e restore independente.
   A regressão simulada de WhatsApp não prova WhatsApp real. Só depois
   apresentar revisão e autorização explícita de instalação; não usar este lab
   para fazer publish de 0.24.6.
6. Depois da instalação única comprovada, releases normais usam somente
   uma autorização do plano e o journal local. O contrato v1 é Node-only.
   Extensão JVM/schema exige um artefato completo, matriz de compatibilidade
   e testes reais de migração/rollback antes de habilitar essa capacidade.

## Rehearsal conservador de troca de imagem (sem WhatsApp)

`.github/workflows/odisseu-single-host-image-lab.yml` roda **somente** no
branch isolado `test/odisseu-single-host-image-lab-v1`, em runner GitHub
descartável, com acesso apenas de leitura ao conteúdo do repositório. Não
publica imagens, nem conecta ao VPS, nem usa credenciais de produção.

- `docker_application_lab.py` usa o **mesmo Coordinator** com dois artefatos
  Node fixture, imagens distintas e camada candidata COPY-only. PostgreSQL
  real, rede Docker interna, role de escrita exclusivos e volume sintético
  de sessão com conteúdo verificado. O app HTTP offline não importa WhatsApp,
  não tem navegador e não possui QR. Testa 503→READY **simulado**, sucesso,
  rollback após uma escrita candidata (transação preservada) e SIGKILL real
  após ativação, com leitura do ID do holder já existente e sem replay.
- A comprovação de acesso antigo negado usa o PostgreSQL de verdade (NOLOGIN,
  finalização de conexões e tentativa do cliente ainda dentro do holder
  antigo), seguida de desconexão de rede, parada e remoção do holder
  descartável. A imagem anterior permanece retida até terminar a prova.
  Backup restaurado em outro banco sintético, não sobrescreve os dados
  atuais. Nenhum volume ou container de produção participa.
- `actual_app_smoke.py` compila separadamente, a partir dos commits públicos
  exatos, a fonte corrigida 0.24.5 (`56405f9`) e a candidata pública 0.24.6
  (`e444b9d`). Não são imagens capturadas da produção. O runtime real de cada
  uma sobe sequencialmente com `WHATSAPP_TRANSPORT=disabled`, rede none, sem
  credenciais, sem mount de sessão e com filesystem somente leitura.
  Preload de teste intercepta os construtores Client/LocalAuth reais: uma
  tentativa de construção termina com erro. A prova espera explicitamente
  WhatsApp **DISABLED** e Chromium **false**, nunca READY real. O processo
  Chromium também não pode aparecer no inventário. Este é um smoke real do
  aplicativo desativado, separado da prova de troca e banco; pode depender
  do build público e ser recusado se faltar dependência.
- O primeiro lab não é a aplicação Odisseu completa, nem Datomic Pro, nem
  prova WhatsApp real. O segundo não testa DB/WhatsApp real. A homologação
  combinada de Odisseu + Datomic em rede descartável continua necessária
  antes de trocar qualquer imagem de produção.

## Homologação combinada: aplicativo real e Datomic Local descartável

Workflow separado `odisseu-datomic-offline-image-lab.yml`, exclusivamente no
branch `test/odisseu-datomic-offline-image-lab-v1`, runner GitHub descartável
e somente leitura do repositório. Constrói as duas imagens Node do código
público exato (0.24.5 corrigida e 0.24.6 pública) e a imagem JVM do código
0.24.5, com o `Dockerfile.jvm` e bridge reais, Client API Datomic Local
1.0.301. A única alteração do Dockerfile de laboratório fixa a URL do
instalador Clojure à versão já utilizada no CI. Não utiliza transactor Pro,
não busca imagens nem artefatos de produção.

O writer JVM usa volume descartável exclusivo, dois DBs sintéticos e
`--network none`. Apenas um Node por vez compartilha a namespace de rede
do writer (loopback); nenhuma porta externa, credencial real, sessão de
WhatsApp ou Chromium. Volume Node **sintético** exclusivo em `/app/data`
preserva apenas o marcador durável de manutenção e dados de laboratório,
jamais autenticação. A troca verifica quiescência do Node e do writer;
reabre o Node somente após a bridge estar pronta. O aplicativo real deve responder `/health` com
WhatsApp DISABLED e `/jvm-health` com bridge Local real conectada. O guard
dos construtores WhatsApp continua obrigatório.

A fixture usa os clientes HTTP públicos reais dentro de cada imagem Node:
trainer, kit e recibo idempotente, bloqueio na plataforma, autenticação
inválida 401, writer congelado 503. Drena/congela, remove holder anterior,
para writer e confirma nenhum holder do volume. Faz backup do volume parado
por mount somente leitura, compara hash exato do conjunto de arquivos,
restaura em clone descartável e observa Datomic
nativo no clone sem transações. Reinicia mesmo JVM no volume original,
troca para candidata e lê dados anteriores, cria novos dados sintéticos;
rollback da imagem Node anterior deve ler ambos os conjuntos de dados.
Ao final, novo clone nativo verifica bases avançadas e recibos/bloqueios
preservados. Não sobrescreve o volume original.

**Limite explícito:** o Dockerfile Pro exige a distribuição
`.build/datomic-pro-1.0.7745/`, ausente no fonte público, e o ambiente Pro
possui transactor, PostgreSQL, TLS e papéis separados. Não acessar material
restrito, dados nem credenciais de produção para este lab. Um PASS de
Datomic Local com bridge real não certifica paridade física Pro, mTLS,
WhatsApp real, migração de schema ou deploy em produção.

### Datomic Pro isolated recovery lab

The dedicated `test/odisseu-datomic-pro-image-lab-v1` workflow runs only on
GitHub-hosted Linux, never on a deploy branch. It downloads the exact public
Datomic Pro 1.0.7745 archive through the existing reviewed SHA-256-pinned
prepare script, uses the original SQL transactor entrypoint and restricted TLS
PostgreSQL setup, and builds the exact two public Node source revisions. All
runtime containers are on internal networks/private loopback; only the isolated
bridge receives the synthetic Client-Pro credentials, and the offline Node
uses its ordinary HTTP client. No real session, production host witness, private
distribution, or actual WA client is used. The lab-only composition is not a
replacement production authority or an installation entrypoint.

The fixture records real Datomic writes and idempotence, durable maintenance
drain, native backup verification/read parity, image change, same-data rollback
and the final backup at advanced bases. Backup copies are **read** with the
native backup database API; the fixture does not claim restore into a separate
Pro/PostgreSQL instance. Also injects exact image startup exit, an unreachable
loopback JVM readiness endpoint yielding 503, and local executor SIGKILL after
a durable candidate-created receipt. The local parent verifies the candidate
container and frozen bridge, then starts the prior image without Mac, with a
120-second lab deadline (unknown runtime/failed prior readiness halts).
The deadline and measured durations are for this synthetic sample only,
not promises of production WhatsApp downtime.

### Actual signed Coordinator + Pro recovery fixture

`test/odisseu-pro-coordinator-lab-v1` is a dedicated GitHub-hosted Linux
branch-only workflow. It exercises the same Coordinator and durable Journal
used by the proposed simplified transaction, with a concrete **lab-only**
physical adapter. The lab signature domain
`odisseu-single-host-deploy-lab-v1` is distinct from the production contract.
The default production validators reject it; lab terminal receipts explicitly
say `readinessMode=http-only`, `httpOnlyReady=true`, `whatsappReady=false`.
Nothing installs an actual production adapter or changes any current host.

Each case has a fresh native Pro 1.0.7745/PostgreSQL storage, private internal
networks, random lab credentials, a single Node fixture data holder, and exact
public image IDs. The coordinator drains via both actual maintenance APIs,
verifies native backups and restores into a *separate* SQL volume/network and
transactor before fencing the prior. The original native DB identity is
independently read before/after. Backups are not restored over current data;
rollback uses the same original storage, verifies schema compatibility, and
revokes the retired bridge HTTP credential (actual 401). Candidate startup
is never considered real WA readiness; the transport is disabled and its
client constructors are blocked.

The root-owned journal is replayed by the same transient systemd service
after a real SIGKILL **after Docker candidate creation and before the phase
receipt**, with no new owner action or activation invocation. The test proves
exact reconciled container ID and one activation intent. It separately
injects startup exit and never-ready HTTP 503. The synthetic outage budget
is 360 seconds with 90 seconds reserved for rollback; inability to prove
current state or prior readiness refuses without overwriting storage.
Measured lab times are not production availability guarantees.

Public test logs contain only synthetic signed operation/event/receipt
envelopes and public keys for independent panel wire testing. No production
enrollment, private keys, runtime token, session or actual WA is exported.

### Steady-state recovery after a Node loss (lab only)

This additional case injects actual SIGKILL into the already-ready public prior
image, rather than treating an unsuccessful publish as an ordinary restart.
The enrolled container, image, storage ID, boot, and single synthetic data
holder are pinned before the fault. It confirms the process stopped, drains and
freezes the bridge, starts the **same** container once, verifies HTTP/JVM health
and the frozen write denial (503), then resumes and reads the original trainer,
idempotent kit receipt and platform block from the unchanged native Pro DB.
The constructor guard still prevents WhatsApp/Chromium. A simulated interruption
after Docker start reopens the private journal and reconciles the actual new
incarnation without another start; a second loss, ambiguity, wrong identity,
OOM or expired budget refuses. No candidate or database restore is performed.
The 120-second limit applies only to the synthetic local test.

The small terminal-diagnostic prototype persists allowlisted stage/reason/exit
code (distinguishes child exit from witness verification) without raw
exception text or credentials. It is tested with a real process exit 2 and
synthetic witness refusal. It is **not** installed in production, and cannot
retroactively determine the cause of the 31 December live Node exit.
