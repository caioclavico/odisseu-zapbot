# Aposentadoria GCP: arquivo externo, restauração e provas (sem autoridade)

Objetivo: verificar uma cópia cifrada **somente de dados** das bases Datomic
fora da GCP e do domínio de falha da VPS de produção. Não transportar
imagem de máquina, Docker volume inteiro, perfis/sessão WhatsApp, segredos
de provedores, chaves da produção, configuração executável antiga ou
autoridade do writer. O dump contém dados pessoais do bot e deve permanecer
privado mesmo após a aposentadoria.

## Bootstrap único, sem depender do Mac para futuras releases

1. Manter a origem fisicamente desligada e sem disco, observação WIF e
   recursos antigos. Inventariar exatamente instâncias/discos/snapshots/imagens
   e mídias, com IDs numéricos, em leitura. Selar o inventário autenticado e
   as provas históricas originais (source-fence, final export, target-import,
   native parity) do enrollment atual. Registrar também os usos de WIF,
   Secret Manager e faturamento. O arquivo externo é uma etapa separada da
   publicação e não autoriza exclusões.
2. **Aprovação A:** proprietário autoriza a cópia data-only para seu
   armazenamento local privado fora da VPS (por exemplo Mac FileVault,
   diretório sem iCloud/Dropbox e permissão 0700; verificar espaço). Criar
   uma identidade RSA 3072+ exclusiva para o archive no destino. A chave
   privada, protegida com senha forte e backup independente, não acompanha
   o archive nem passa pela VPS. Registrar o SHA-256 SPKI público. Inscrever
   duas identidades Ed25519 distintas, dedicadas à prova da fonte e à prova
   do restaurador, nunca aquelas de release/WIF/witness/site.
3. Conferir runtime atual, topologia, claim, enrollment, imagens existentes,
   scanner reviewed #387 e mínimos das bases. Conferir as duas identidades
   nativas com os IDs admitidos da linhagem (não dos dados restaurados).
   Com orçamento de recursos e um lock de operação local, obter o
   checkpoint completo #387 *antes* e *depois* do dump fixo
   `proof_operations.snapshot_dump`, limitado à tabela
   `public.datomic_kvs` em snapshot PG repeatable-read read-only.
   Scanner via observer SQL somente leitura TLS verify-full e nonce
   único, usando `persist_source_observation`; verificar hashes de
   identidade, bases, schema/current/history. Não reutilizar valores do
   dump como expectativa. Ambos os checkpoints devem ser exatamente
   iguais. Se houver drift de bases ou indisponibilidade, preservar estado
   e recusar. Não automatizar repetição; diagnóstico primeiro. Caso seja
   necessária uma janela de drenagem/congelamento para igualdade, pedir
   autorização explícita específica e restaurar operação protegida.
4. Em pasta nova 0700, `external_archive_v1.seal_dump` lê somente o
   dump PG pinned, cifrando AES-256-GCM com chave aleatória envolvida por
   RSA-OAEP-SHA256 da chave pública do destinatário; valida o hash do
   plaintext durante a cifra e não sobrescreve nada. A chave AES nunca
   integra o artefato em claro. O manifest fonte tem `SOURCE_FIELDS`,
   precisa vincular os dois checkpoints idênticos, digest KVS, lineage,
   inventário, destinatário, cipher SHA/bytes e marca data-only. O operador
   autenticado assina o canonical JSON com Ed25519 sobre
   `SOURCE_PROTOCOL + "\n" + payload`, no formato envelope local da
   implementação. Transferir somente ciphertext e manifest/recibos,
   mediante aprovação A. Confirmar SHA no destino. Não copiar para
   workspace, Site ou Library pública. Preservar dump original em área
   protegida até confirmação; limpeza posterior separada e limitada aos
   temporários de nova criação.
5. No destino offline, preparar engine isolado com as imagens Linux AMD64
   PostgreSQL 17 e Datomic Pro aprovadas, sem volume de produção, sem
   dependência da rede GCP ou Contabo. Os pins de imagem e código devem
   vir do enrollment revisado independentemente do archive. Se Datomic
   Pro ainda não existe no destino, admitir a distribuição/imagem
   revisada, **sem dados nem configuração**, respeitando licença; não
   puxar outra imagem silenciosamente. No Mac ARM, validar compatibilidade
   AMD64 e espaço/memória do Docker. O runner #387 usa caminho fixo Linux
   /usr/bin/docker e /proc/meminfo; executar o mesmo adaptador no ambiente
   Linux isolado no Mac (ou homologar adapter local específico com socket
   Unix e budget fixos). Não apontar o Docker do restore para socket remoto.
6. O custodiante valida `verify_source` com pins locais, somente então
   usa `recover_dump` com a chave RSA privada separada. O destino de
   plaintext é um scratch privado, cifra em repouso, novo e exclusivo,
   fora de pasta sincronizada. Cifra é autenticada antes de admitir
   resultado; no erro o arquivo incompleto gerado é removido.
7. Executar restore SQL isolado `proof_operations.build_proof` e
   `native_checkpoint_v2.verify_native_restore` usando o dump e os pins
   atribuídos na etapa 3, com BuildKit `--network=none --pull=false`,
   scratch tmpfs, sem runtime WhatsApp/transactor antigo, sem publish
   ports, sem mounts do host produtivo. KVS conforme digest antes/depois;
   papel de observador somente read-only; `native-receipt.json` com
   observações schema/current/history dos dois bancos deve coincidir
   exatamente com manifest. O backup local de deploy na Contabo não
   substitui esta prova. CI sintético também não substitui.
8. O restaurador independente produz `RESTORE_FIELDS` do resultado
   **real** desse ensaio e assina com sua identidade Ed25519 própria
   sobre `RESTORE_PROTOCOL + "\n" + payload`; inclui os mesmos pins de
   imagens, scanners, cipher e destinatário. `verify_archive` valida
   assinatura/pins/exatidão/paridade e produz canonical JSON com o shape
   ARCHIVE já definido no contrato #382. Nunca tratar a assinatura de
   um JSON declaratório como prova de execução: a custódia independente e
   evidência de restauração são premissas explícitas, não autodeclarações
   imputadas por software. Preservar ciphertext, manifests, recibos, chave
   de recuperação com custódia separada; não preservar plaintext ou
   fixture restaurada como runtime.
9. Antes da aposentadoria real, homologar o enrollment monotônico e
   adaptadores independentes de autenticação de inventário, archive,
   autorização, ausência administrativa e revogação. Testar cada
   entrypoint de release/rollback/recuperação/controlador sem GCP em
   staging. Se prova ausente, adulterada, stale, 403, 404 isolado, timeout
   ou API desativada: recusar, não criar autoridade. A prova ARCHIVE não
   autoriza deploy nem comprova ausência da origem; não substituir o
   estado do GCP por uma resposta simulada.
10. **Aprovação B:** proprietário recebe inventário exato e prova do
    restore externo e autoriza a retirada irreversível dos recursos
    específicos. Registrar autorização assinada separada, janela
    protegida, recibos de operações e enumeração administrativa
    autenticada completa da ausência, sem recriação da fonte. Nota:
    snapshots padrão podem passar por reciclagem/retensão antes de
    eliminação permanente. Não desativar billing enquanto não se
    comprovar ausência, desligamento de dependências e continuidade
    protegida Contabo sem fonte. Auditoria posterior da fatura. Nenhum
    desses atos é autorizado por este documento.

## O que esta entrega prova

- Testes sintéticos RSA + AES-GCM round-trip e recusa de adulteração,
  overwrite e prova native/restore divergente. Os dados de teste são
  apenas bytes artificiais com cabeçalho PGDMP, **não um restore Datomic**.
- Um manifest externo não substitui o receipt #382; apenas o produz
  após autenticação da origem e do restaurador. Sem integração no live.
- Não transmite dados, não cria recurso novo nem remove armazenamento.
- Pendências: aprovação A, admissão das imagens isoladas no destino,
  coleta real source bracket, restore real externo, monitor permanente
  de custódia, adapter de todos os entrypoints e aprovação B.
