# Composição Pro — portas da aplicação e contrato de autoridade física

`odisseu.bridge.pro-runtime/start!` compõe os dois stores reais e a bridge real,
via Client Pro. Não é chamado pelo entrypoint Local e não há main, configuração
automática, Compose ativo, flag, seed, migração ou fallback que o habilite.

A configuração admissível é fechada: endpoint e nomes fixos por escopo,
identidades dos bancos observadas no Client API e fornecidas pela autoridade,
IDs completos opacos dos DBs (sem inferir UUID nem renomear IDs nativos), IDs UUID
canônicos de instância/lease, quatro segredos distintos e diretório de
manutenção preexistente e congelado. A proposta de nomes Contabo
`odisseu-pokemon` e `odisseu-platform` não provisiona bancos. O escopo real
requer validação de hostname do Peer; somente o escopo sintético preserva o
contrato TLS já estabelecido da prova privada. O certificado e a rede
exclusiva do ambiente real ainda precisam de homologação.

## Fronteira de confiança

O `PhysicalLeasePort` é uma porta **in-process** não bloqueante, implementada
por futuro adaptador host confiável. Não existe hoje uma implementação que
possa aceitar JSON, variável de ambiente, arquivo auto-declarado, mutex
cooperativo, TTL ou assinatura não verificada como autoridade física.

O host deve conferir, contra a operação autorizada, identidade/boot da
máquina, container e imagem, geração do holder, identidades imutáveis dos dois
DBs (identificadores opacos completos do Peer nativo) e bases nativas frescas,
exclusividade de acesso de rede e credenciais de escrita e prova de
fencing do holder anterior, incluindo reconciliação de operações/recibos
incertos. Deve manter um mecanismo físico que impeça outro writer enquanto
a instância antiga ou transações admitidas ainda possam escrever. Expiração
não é prova de término. A observação é local, monotônica e
limitada a 30 segundos e só renovável para o mesmo holder/generation,
com bases nativas positivas e monotônicas desde a observação v2 inicial; não pode reemitir geração
revogada. O processo não aceita outra geração sem nova instância.

A bridge inicia congelada antes da abertura do socket local. A admissão de
leituras, mutações, ACKs e sweeper passa pelo gate existente. Perda/erro de
observação é latch permanente de recusa dentro daquele JVM; o status expõe
essa recusa sem segredos. As rotas legadas de auditoria/reconciliação A6
que passavam fora da admissão permanecem acessíveis apenas no caminho Local
original; a bridge guardada aceita exclusivamente controles de manutenção. Resume exige zero leituras/escritas ativas, observação
ainda válida e revalidação somente leitura dos dois bancos. O caminho Local
sem guard mantém a API/comportamento existente.

Os atributos de schema (ident, tipo, cardinalidade, unicidade) e o conjunto
exato de recibos de migração Pokémon são verificados, não aplicados.
A observação v2 deve vincular as bases do Peer nativo às identidades exatas;
a bridge compara nome/ID completo no conn e no valor DB observado, e usa
somente a base t do valor DB fresco, nunca t potencialmente cacheado no conn.
As mesmas bases são verificadas novamente pela observação final sob o lock,
imediatamente antes de persistir a abertura. Se uma testemunha monotônica
avançar entre o fim da inspeção e essa observação final, a bridge permanece
congelada até nova inspeção independente. Revogação ou regressão continua
inadmissível para essa instância, sem mudança de identidade. O store da plataforma é criado
somente após verificação do schema, sem a
transação incondicional do bootstrap. Isso não substitui paridade completa
de migração, verificação de dados opacos, histórico nem prova externa de
reconciliação.

`quiesce-and-stop!` fecha a admissão, drena, congela, aguarda leituras e
solicita o encerramento da bridge apenas após o drain confirmado antes do
deadline. O timeout das consultas de schema é explícito, mas o lock do gate
pode estar ocupado por uma verificação remota: o supervisor do host ainda
precisa impor seu próprio limite de tempo. Health HTTP é liveness, não prova
de admissão. Não libera lease, não garante
encerramento do processo nem classifica um commit remoto incerto como
inexistente. Falha preserva o bloqueio de novas leituras/escritas e exige operador.

## Provas e pré-requisitos

A regressão executa stores e bridge reais sobre Local descartável, injeta
identidades sintéticas observadas e uma autoridade de teste exclusivamente
in-process. Verifica startup congelado, recusa sem lease/endpoint/DB/schema
corretos, token, operação permitida somente após resume, perda de lease,
bloqueio de leitura e ACK de outbox, latch e drain. Não é homologação física
nem prova de integração Pro por si só. A regressão #335 separada usa o Client
Pro fixado para carregar o namespace e prova o contrato HTTP por Node/Local;
a execução Pro real continua um passo operacional separado.

Antes de ativação: implementação e prova independente do adaptador físico,
gateway privado autenticado com hostname válido, configuração de container
imutável e segredo/volume de manutenção privados, exportação lógica Local→Pro
de cópia imutável autorizada e verificação completa, testes de perda de lease
sob carga/commit incerto, restart e backup/restore real, e autorização de
cutover. HTTP e WhatsApp devem ser fases distintas: nenhuma sessão WA ativa
no destino antes da prova de parada da origem e exclusividade de writer.
A volta após novas escritas exige reconciliação segura, não restauração cega
de um snapshot anterior.


### Identidades preservadas por restore nativo

O nome lógico selecionado pelo Client Pro pode ser diferente do prefixo do ID
nativo restaurado. A restauração verificada mostrou os nomes lógicos
`odisseu-pokemon` e `odisseu-platform` com IDs originais preservados,
respectivamente dos bancos de ensaio core e platform. O Client e Peer nativo
concordaram integralmente no ID e basis. Por isso a validação de formato
aceita somente os dois prefixos correspondentes à função de cada banco;
claim, witness, conexão e valor DB continuam exigindo igualdade exata do ID
completo e os nomes lógicos não são flexibilizados. Os prefixos sintéticos
não são aceitos em Contabo. Isto não habilita nenhum runtime.

O teste com Client Pro em rede interna confirmou o acesso autenticado; a
validação de hostname falhou. A documentação oficial do
[Peer Server](https://docs.datomic.com/operation/peer-server.html) explicita
que a conexão Client/Peer Server não oferece validação SSL de hostname.
A composição de produção ainda exige esse requisito: qualquer alternativa
de transporte (por exemplo, um túnel autenticado de ponta a ponta isolado
em namespaces dedicados) requer uma alteração arquitetural e prova negativa
independente; não há fallback automático para TLS sem validação.

### Transporte mútuo autenticado (contrato de topologia v2)

A prova descartável local com stunnel rejeitou acesso direto, certificado de
cliente ausente, cliente de identidade errada e servidor com hostname errado.
Na Contabo, um ensaio separado de leitura, com a mesma configuração mTLS em
dois namespaces e imagem AMD64, alcançou ambos os bancos restaurados usando
Client Pro sobre loopback; o acesso direto ao Peer foi recusado. Os holders do
ensaio foram encerrados. Não foi ligado o bot, nem efetuada migração de schema
ou transação de jogo.

A alternativa de produção é um escopo separado `:contabo-mtls`. O endpoint
fixo é `127.0.0.1:8998`: a camada interna Client Pro conecta apenas ao túnel
local, sem validação de hostname pelo cliente interno, enquanto o canal
externo TLS 1.3 autentica ambas as pontas com CA e SAN esperados. O Peer puro
também escuta exclusivamente em loopback. O escopo anterior `:contabo` não
muda e ainda recusa hostname não verificável, sem fallback. A alternativa
exige observação assinada de espécie v3, diferente da observação v2.

A topologia v2 vincula, em seu digest, os dois sidecars stunnel exatos,
seus IDs e configuração de namespace; somente cada tunnel pode compartilhar
o namespace do seu holder. A rede de clientes é interna; o PostgreSQL continua
com TLS verify-full. O plano v2 admite apenas o volume final separado
`odisseu-final-postgres-v1`, preservando as bases restauradas quando a
implantação efetivamente for preparada. A verificação local root exige
diretórios privados, configuração fixa, hashes dos materiais, SANs, validade
e cadeia de ambos certificados e correspondência entre certificado e chave;
o kernel deve mostrar listeners exatos (loopback 8998 e túnel 8443) pertencentes
aos PIDs corretos. Nenhum material secreto é impresso.

Este contrato ainda não instala a topologia, não cria signer, não autoriza
gravação, não habilita o entrypoint real nem faz corte. A prova de source fence,
sincronização final, migrações, closure e supervisão de lease continua
obrigatória. O teste isolado não é autorização operacional.
