# Deploy web Contabo: contrato de plano e journal (sem autoridade)

A comunicação do Site com a VPS já foi comprovada em modo canário, sem publicar. Esta camada estabelece o contrato local da próxima etapa, mas não instala serviço root, executa processos, habilita botão ou inicia o Odisseu.

- O host inscreve plano imutável com SHA de master, versão, imagens atuais/candidatas, admissão, topologia, claim, checkpoint e recibos de backup, rollback e prova da imagem. O plano só vale por 15 min. Primeira capacidade: troca apenas Node; writer permanece a mesma imagem. A validação exige provas locais reais e CI exato, por callbacks delimitados, não meros hashes do pedido.
- O Site deve assinar cada ticket de 90 s com sua própria chave Ed25519; a chave pública deve ser inscrita no host separadamente da chave do canário. O executor confirma bytes canônicos, SHA exato do plano, revisão, versão, admissão, opção de anúncio e prazo; nenhum dado do pedido se transforma em comando ou caminho.
- O journal protegido usa lock exclusivo, intenção durável antes de cada fase e recibo após a validação. Repetir ticket, pular fase ou recomeçar de estado incerto recusa. Falha preservada exige reconciliação explícita, nunca repetição automática de release. O módulo não executa as fases; elas precisarão ser adaptadas do fluxo protegido já homologado e verificadas em staging, inclusive interrupções e rollback. Após qualquer liberação possível, nunca restaurar um checkpoint antigo sem reconciliar novas transações.
- Anunciar é uma autorização distinta e só poderá ser ativada com runtime comprovado para a regra de grupos ativos nas últimas 168h e digest exato do texto. O usuário opta; o padrão é sem anúncio. O anúncio não é parte de uma fase que possa ocorrer antes de READY.

Teste local: `python3 -B -m unittest discover -s deploy/contabo-datomic-pro/runtime/web-deploy -p 'test_*.py'`. Os testes de contrato usam callback sintético; o adaptador Ed25519 com pin SPKI também é testado pelo CI isolado com chave descartável. A implantação protegida e a prova real do coordenador ainda devem ser homologadas.

### Adaptador local selado (não instalado)

`sealed_executor.py` conecta a coordenação fixa a implementações de fase
inscritas localmente: manifesto canônico com SHA-256, raiz e diretórios
privados, arquivos regulares root-only sem links, script exato executado por
Python isolado sem shell ou parâmetros de comando vindos da rede. Cada fase
deve produzir um recibo e artefato root-only vinculados ao ticket, plano e
fase, com SHA-256 verificado. Recibo inexistente, incorreto ou de outro
plano preserva a recusa. Nenhum script real de produção está inscrito.
O instalador precisa validar backups atuais, ensaio de rollback e verificação
de estado vivo antes de assinar readiness; a fila web é separada do canário.


### Preparação automática (ainda sem autoridade de publicação)

O transporte isolado consulta a fila de preparação, baixa somente o ZIP
associado ao ticket e valida tamanho e SHA-256. A ponte root confere
independentemente a assinatura Site, o ZIP e os limites do patch; registra
uma intenção durável antes de construir uma imagem COPY-only. A preparação
não inicia containers, não muda mounts, não toca nos bancos e não concede
autoridade. A recusa/crash não é repetida. A conclusão significa apenas
imagem candidata construída; não é pronta para publicar.

A instalação única deverá provisionar os diretórios privados `preparation`
e `candidates` (root 0700) e `identity/site-public.json` (root 0400) com a
chave pública Site previamente conferida. O teste real da imagem, backup,
rollback, plano de fases e liberação permanecem requisitos independentes.

### Geração de provas independente (sem publicação)

A próxima etapa recebe somente um ticket Site `generate-proofs-no-release` de
90 s, vinculado ao recibo root da imagem preparada. O serviço root mantém uma
intenção de uso único, envia fases assinadas e preserva falhas sem repetir.
O transporte separado não recebe credenciais de produção, Docker ou sudo.

A imagem candidata e a imagem anterior são verificadas em builds offline,
sem sessão, bancos ou volumes de produção. O PostgreSQL exporta um snapshot
repeatable-read somente leitura da tabela Datomic KVS; `pg_dump` usa esse
mesmo snapshot. O restore usa uma instância PostgreSQL inteiramente isolada
em tmpfs BuildKit, sem rede, recebendo apenas ciphertext no contexto de build e uma senha aleatória de 64 bytes por secret mount, e prova a
contagem e SHA-256 de todas as linhas (incluindo bytes e nulos). Backup local
AES-GCM é verificado por descriptografia e hash antes de remover a cópia
plaintext redundante; não é backup externo nem disaster recovery. Limites de
recursos, tamanho e tempo recusam condições inadequadas. Nenhuma base live é
recuperada/restaurada. Não execute `docker run` em produção para a prova.

O recibo **não autoriza deploy**: valida imagem, backup/restauração do KVS e
integridade da imagem anterior. Não afirma execução de rollback real; a
validação/rehearsal do adaptador das fases protegidas permanece requisito
independente. Os entrypoints `root_prepare_proof_only` e
`transport_prepare_proof_only` não chamam a publicação. O botão web deve
mostrar fases assinadas e nunca inferir `READY` a partir desta prova.

Uma recusa comprovada por `secret backup too big. max size 500KiB` pode ser reconciliada uma única vez por intenção root vinculada ao recibo original, sem repetir imagem ou backup. O dump original é verificado por SHA-256 e não entra no contexto; ciphertext AES-256-CTR (senha aleatória independente, PBKDF2-SHA256) é fixado por SHA-256, descriptografado dentro do tmpfs e o hash do dump é novamente conferido antes do restore. A chave transitória é descartada depois do build; o backup durável é cifrado e verificado por AES-GCM. O recibo original continua preservado e a recuperação não concede autoridade de publicação.

### V2 experimental: gerações consecutivas, rollback e progresso firmado

**Este PR não instala nem ativa V2.** A publicação real 0.24.4 usou V1,
um adaptador específico para Node. O protocolo antigo continua sem aceitar
qualquer ticket V2; trocar só a versão de um patch/manifesto antigo não torna
uma candidata elegível.

O novo contrato separa cinco responsabilidades:

- `candidate_pipeline_v2.py`: preparação e provas são dois tickets assinados
  distintos, com artefato fixado por bytes, identidade candidata/procedência
  conferida pelo adaptador local, intenção antes de efeitos e recibo imutável.
  A mesma trava do executor impede concorrência. Uma geração concluída é
  consumida somente depois do terminal oficial associado; as evidências
  antigas ficam no journal. Órfão, recusa ou crash bloqueiam novas operações.
- `lifecycle_v2.py`: aceita revisão/versão genéricas, mas somente capacidades
  expressamente inscritas em perfil root local (Node, writer/JVM, schema,
  rollback, anúncios). Verifica a assinatura Site, prazo de 90 s e plano
  imutável de até 15 min. Uma renovação de plano expirado exige mesmas provas
  e bindings, verificação viva e **novo** ticket vinculado a novo digest.
  O plano é de uso único; não há retry automático de recusa.
- `lifecycle_proofs_v2.py` e `sealed_profile_v2.py`: conferem registros locais
  por SHA, paridade KVS de restore isolado, backup autenticado, ensaio offline
  do código anterior, compatibilidade com schema, manifesto de migração
  e vínculo à candidata. O perfil fixa código local de todas as operações,
  sem executar scripts ou Dockerfiles vindos do artefato/HTTP. Antes de
  aceitar output de fase, exige recibo e artefato duráveis com digest conferido.
- Rollback é uma **nova operação autorizada**, nunca um ramo de exceção
  da publicação anterior. Só aceita código/imagens comprovadamente
  compatíveis com o schema atual; não baixa o schema e não restaura bases
  antigas. Recolhe checkpoint/backup após drenar writer e exige mesmas
  identidades nativas e bases monotonicamente não decrescentes até a liberação.
  Qualquer regressão ou evidência ausente recusa. Um rollback real em staging
  ainda precisa ser demonstrado; o ensaio unitário não atesta produção.
- `announcement_scope_v2.py`: somente após terminal assinado local da
  publicação mais recente, versão/imagens atuais, writer aberto, WhatsApp
  READY e autorização de digest do texto. A interseção local exige associação
  positiva do bot ao grupo, comando válido nas últimas 168 horas, ausência
  de opt-out e lote de até 300 grupos. Revalida associação/atividade para
  cada destinatário no runtime e mantém idempotência Datomic existente.
  A intenção privada é registrada antes de enfileirar; não repete tentativa
  incerta. O modo padrão, rollback, falta de cobertura e/ou ausência de
  destinatários elegíveis não geram envio. Nenhum ID, texto, dump ou caminho
  é transmitido ao Site. Testes usam apenas mensagens e identidades sintéticas.

O progresso V1, independente do plano V2, passa a emitir do root
`root-prep-progress` e `root-release-progress` por rotas dedicadas. O envelope
assina namespace, tempo, nonce e bytes canônicos. O campo `claimedAt` vem da
intenção durável; atualizações assinadas podem seguir após o prazo do ticket.
Preparação distingue artefato conferido, imagem construída (**não** testada)
e recibo pendente. Publicação distingue intenção de fase, comprovante e
recusa preservada. Heartbeat de 10 s e transporte opaco; falha da telemetria
de progresso não impede o recibo terminal. Somente recibo terminal oficial
conclui job no Site. O transporte não ganha Docker, root, chave de assinatura
root, ou capacidade de iniciar fases.

#### Gate de implantação única (ainda pendente)

V2 não é autorizado até que um perfil local real, revisado e homologado
implemente `observe`, proveniência e CI da **revisão exata**, preparação de
imagens em ambiente isolado, provas e cada fase fixa. O adaptador existente
V1 e os scripts de admissão readmit-ban-* da virada 0.24.4 contêm pins
específicos: não devem ser aceitos para outra versão. O instalador único deve
vincular chaves/identidades, ativar protocolo V2 no Site, demonstrar sucessores
com código real e testar rollback, backups externos, versão e telemetria.
Os adapters JVM/schema ficam recusados até prova real de migração em restore
isolado, invariantes e compatibilidade da imagem anterior com o schema novo.
A aplicação de migrações não deve restaurar saves ou reintroduzir writer duplo.

A observação de origem deve continuar recusando enquanto não houver prova de
aposentadoria física assinada e independente. O estado v1 local da migração
não é autorização para apagar armazenamento GCP: o gate síncrono de origem
de cada fase ainda deve ser substituído por verificador root de receipt
irreversível, com inventário exato, controle de todos os artefatos bootáveis,
backup recuperável fora GCP, revogação de autoridade e aceite do proprietário.
Não simular `sourceRetired:true` para contornar esse requisito.

Comando focal (não toca em rede, containers, dados reais ou sessão WhatsApp):

```sh
python3 -B -m unittest discover -s deploy/contabo-datomic-pro/runtime/web-deploy -p 'test_*.py'
TMPDIR="$(cd "${TMPDIR:-/tmp}" && pwd -P)" node --test test/release-bootstrap.test.cjs test/release-announcer.test.cjs test/release-announcement-receipt.test.cjs test/js/odisseu-telemetry.test.cjs
```
