# Aposentadoria definitiva da origem GCP (sem autoridade de publicação)

A origem desligada e sem disco anexado é **isolamento físico reversível**. Não é prova de que o runtime original não pode ser recriado, e não autoriza desligar APIs, credenciais federadas ou faturamento. O controlador pós-virada pode verificar a paridade histórica e a topologia local enquanto observa a origem fora do caminho crítico; os adaptadores históricos de pausa, readmissão, reconciliação e release ainda exigem uma observação autenticada da VM GCP original. A remoção dessa dependência deve integrar a próxima geração, não falsificar uma resposta da API nem transformar indisponibilidade em ausência.

## Contrato proposto e validado offline

`deploy/contabo-datomic-pro/runtime/web-deploy/source_retirement.py` verifica, sem rede ou escrita, um envelope JSON canônico assinado por uma chave Ed25519 de aposentadoria inscrita e pinada independentemente pelo host (não a chave do Site). Seu resultado (`RetirementEvidence`) é prova histórica de fechamento da origem; `release_authority` permanece `False`. O executor deve, separadamente, validar candidato, restauração, writer único, estado operacional, fencing, topologia, assinatura de witness e autorização da publicação. Não transforme esse resultado em exceção ao guard de publicação.

O contexto confiável do verificador deve ser adquirido de enrollment local root-only durável, nunca do ticket recebido do Site. O contexto fixa identidade exata da origem, SHA do fencing e da paridade de importação, bases mínimas, topologia, claim, enrollment, identidade do destino de backup, inventário e SHA do envelope completo. Fixa também epoch e predecessor: não aceitar uma afirmação antiga após reinscrição. Uma nova geração só pode ser inscrita após verificar a cadeia e avançar monotonicamente um registro durável; nenhum fallback para um pin anterior quando falta prova. O módulo não instala esse journal, não grava enrollment, não contém signer e não emite proofs.

A evidência é vinculada por SHA-256 e deve ser autenticada por adaptadores independentes em cada categoria:

1. Inventário completo e canônico dos computadores/discos/snapshots/imagens e demais mídias bootáveis da origem, enumerado por uma identidade administrativa autenticada. Incluir artefatos de recuperação e antigos ambientes auxiliares que possam conter ou recriar o runtime legado. A identidade de cada item é a combinação tipo/ID/nome, não apenas um nome potencialmente reutilizável. O inventário local fixado não pode ser escolhido pelo pedido remoto.
2. Arquivo criptografado somente de dados fora da GCP e fora do domínio de falha da VPS produtiva. Confirmar destino exato e custódia, manifesto, autenticação, restore de ensaio isolado e bases mínimas das duas bases Datomic. Não exportar runtime bootável, sessão WhatsApp reativável ou autoridade antiga. Backup da publicação cifrado na própria VPS é útil para rollback, mas não basta como disaster recovery independente.
3. Decisão explícita do proprietário para aposentadoria irreversível dos itens exatos do inventário, vinculada ao arquivo externo verificado. A decisão não autoriza deploy e deve anteceder qualquer destruição. Desligar, desanexar e suspender agendamentos não são autorização de eliminar o armazenamento preservado.
4. Prova de ausência administrativa de cada item original após a operação autorizada: enumeração completa autenticada e recibos de operação da mesma identidade e recurso exato. `403`, timeout, API desativada, projeto inacessível, resposta isolada `404`, VM parada ou disco desanexado não são evidência suficiente. Um artefato faltante, contraditório ou não autenticado recusa a transição.
5. Prova de que o runtime legado não possui autoridade operacional/de escrita e não será recriado enquanto a Contabo estiver ativa. Remover credenciais específicas antigas somente após mapear seus usos; evitar revogar credenciais de terceiros ou uma sessão compartilhada que ainda sustenta a produção. Guardar recibos de revogação e prova da custódia do archive de dados.

Os callbacks `read_evidence` e `authenticate_evidence` são fronteiras explícitas: devem ler artefatos protegidos e verificar observações independentes, autorização do proprietário e restore. Um hash prova integridade, mas não torna um JSON alegando "ausente" verdade. O signer local não deve fabricar fatos. O contrato rejeita ausência parcial, snapshots omitidos, backup local/stale, evidência não autenticada, mudança de destino/pin, epoch anterior, `release_authority=true`, e assinatura inválida. Os testes são sintéticos, incluindo Ed25519 real com chave descartável; nenhum recurso GCP é alterado.

## Sequência operacional futura (não executada por este contrato)

- Inventariar custos e recursos atuais em leitura, incluindo políticas de snapshots e credenciais dependentes. Conter custos reversíveis fora da produção apenas com autorização (parar laboratório e suspender criação de novos snapshots preservando os existentes).
- Homologar arquivo externo restaurável e verificação de exatidão de dados; revisar inventário ao vivo e autorizações de eliminação antes de qualquer suspensão final.
- Preparar em lab o enrollment antirollback e os adaptadores de evidência autenticada. Simular indisponibilidade GCP, identidade recriada, API desativada, ausência parcial, recuperação indevida, restart, falha de fase, retenção de estado anterior e bloqueio de autoridade concorrente. Recusar sem alterar produção até que todas as provas sejam autênticas.
- Executar a aposentadoria irreversível somente com aprovação separada dos recursos exatos e checkpoints; manter recibos. Durante desativação de dependências, garantir writer único e que a fonte não possa retornar. Reinscrever o controlador e o executor com a prova nova e testar todos os entrypoints sem GCP em staging. Confirmar backup, restauração, recuperação e publicação da Contabo sem depender da origem. Não desligar billing até esse teste e a auditoria das outras integrações.
- Reconciliar cobrança residual após janela de atualização da fatura e validar que não restam recursos/compromissos dependentes no projeto. Não afirmar custo zerado somente porque a VM antiga está parada.

## Testes

```bash
python3 -B -m unittest discover -s deploy/contabo-datomic-pro/runtime/web-deploy -p 'test_*.py' -v
```

A instalação dos adaptadores, auditoria real da fonte, restore externo, eliminação/revogação reais, validação de independência e corte de faturamento permanecem tarefas posteriores autorizadas separadamente. Não há autorização de produção neste documento ou módulo.
