# Odisseu ZapBot

<p align="center">
  <img src="artwork/odisseu-sereias.jpg" width="460" alt="Odisseu amarrado ao mastro, ignorando as sereias enquanto joga Pokémon no celular">
</p>
<p align="center"><strong>Nem o canto das sereias é mais forte que uma boa raid.</strong></p>
<p align="center">Um bot para WhatsApp, jogos sociais e um RPG Pokémon persistente.</p>

[Código-fonte](https://github.com/caioclavico/odisseu-zapbot) · [Histórico de versões](CHANGELOG.md) · [CI](https://github.com/caioclavico/odisseu-zapbot/actions) · [Como contribuir](CONTRIBUTING.md)

## O que é o Odisseu?

O Odisseu é um projeto independente, desenvolvido por fã, que transforma grupos de WhatsApp em espaços de convivência, jogos e aventuras. O principal jogo é o **Pokémon Odisseu**: cada treinador monta um time, captura espécies, evolui Pokémon, participa de raids, disputa batalhas e percorre a Liga de Kanto sem precisar sair da conversa.

O bot também oferece utilidades, moderação, enquetes, lembretes, quiz, recomendações de músicas e filmes, entre outros comandos. O foco técnico do projeto é um backend confiável, com regras testáveis, persistência transacional e separação entre domínio e transporte.

> **Produção:** em 29/12/2026, a versão `0.24.4` foi publicada na Contabo pelo painel privado, com recibo assinado, WhatsApp `READY` e telemetria confirmando a nova versão. A branch `master` contém a candidata aprovada; a versão da `dev`, o CI e o número no pacote não são, sozinhos, prova de publicação.

## Comece a jogar

Em um grupo onde o Odisseu esteja disponível, envie:

```text
!pokemon
!pk ajuda
!pk inicial
```

`!pokemon` (ou `!pk`) abre a entrada do jogo; `!pk ajuda` apresenta os comandos e `!pk inicial` permite escolher o primeiro Pokémon.

| Comando | O que fazer |
| --- | --- |
| `!pk info` | Conhecer o jogo e a versão instalada |
| `!pk treinador` | Consultar progressão e perfil |
| `!pk time` | Ver seu time |
| `!pk cacar` | Iniciar uma caçada e seguir as instruções da batalha |
| `!pk atk` | Consultar ou executar ataque no contexto da batalha, conforme a ajuda |
| `!pokedex` | Consultar a Pokédex |
| `!mochila` / `!loja` | Ver inventário, itens e compras |
| `!pk gym` / `!pk liga` | Explorar ginásios, territórios e a jornada de Kanto |
| `!pk raid` | Consultar e participar de raids cooperativas |
| `!pk pvp` | Consultar as opções de combate entre jogadores |
| `!pk missoes` / `!pk eventos` | Abrir missões e eventos disponíveis |
| `!pk novidades` | Consultar o histórico da versão instalada |

### Gameplay

- **Coleção e progressão:** Pokémon iniciais, captura, evolução, nível, XP, golpes, doces, ovos e espaço de coleção.
- **Batalhas:** caçadas, combate por turnos, PvP, ginásios NPC, insígnias, Elite e Campeão.
- **Multijogador:** raids cooperativas, territórios semanais, rankings e trocas.
- **Economia:** moedas, itens, bolas, mochila, loja, recompensas e resgate de itens pendentes.
- **Eventos e missões:** objetivos diários, semanais e temáticos, surtos e festivais; a elegibilidade depende da janela e da configuração do grupo.

Os nomes de comandos, regras e recompensas podem mudar entre versões. Use `!pk ajuda`, `!pk novidades` e `!pk eventos` como referência da instância em execução. O [calendário sazonal 2026–2027](docs/pokemon-eventos-sazonais-2026-2027.md) documenta Natal em Kanto e Festival da Virada.

## Outros comandos

| Categoria | Exemplos |
| --- | --- |
| Grupo | `!enquete`, `!votar`, `!lembrete`, `!lembretes`, `!sorteio`, `!retrospectiva`, `!resuma` |
| Utilidades | `!previsao`, `!noticias`, `!cotacao`, `!defina`, `!traduza`, `!pergunta`, `!horoscopo`, `!piada`, `!curiosidade` |
| Música e cinema | `!musica`, `!musica genero rock`, `!filme`, `!filmes`, `!genero`, `!oscar` |
| Jogos | `!quiz`, `!velha`, `!naval`, `!adedonha`, `!bola8`, `!rank` |
| Administração | `!bloquear`, `!desbloquear`, `!ban`, `!status`, `!meuid` |

Exemplos de sintaxe:

```text
!musica Holy Diver | Dio
!lembrete 30m reunião
!enquete Qual jogo? | Pokémon | Quiz
!resuma 8h
!bloquear anúncio
```

Use `!ajuda` para o menu completo. O prefixo padrão é `!`. Comandos administrativos respeitam permissões do grupo e as políticas da instância.

### Moderação

O `!ban` funciona em grupos e exige autorização do solicitante. O Odisseu consulta os cargos atuais do WhatsApp (`isAdmin`/`isSuperAdmin`); a configuração de administradores do bot, quando utilizada, é uma autorização explícita, não um cadastro inferido dos grupos. A associação entre telefone e LID depende do par confirmado pelo WhatsApp. Na versão 0.24.4, a permissão efetiva de remover o participante é decidida pela API nativa do WhatsApp; uma resposta de sucesso só é enviada após confirmação da remoção no mesmo grupo.

## Arquitetura atual

O Odisseu adota **arquitetura hexagonal pragmática** (ports and adapters) e um monólito modular no domínio. Node.js/Chromium cuidam da sessão e da experiência de conversa; a JVM Clojure executa as regras e a persistência. Isso permite testar o domínio sem depender do WhatsApp, de interfaces gráficas ou de credenciais reais.

```mermaid
flowchart LR
    U[Grupo WhatsApp] <--> WA[whatsapp-web.js / Chromium]
    WA <--> N[Node.js + ClojureScript]
    N <-->|HTTP privado| J[JVM Clojure / Bridge]
    J --> A[Casos de uso e portas]
    A --> D[Domínio Pokémon e plataforma]
    A --> P[Adaptador Datomic Client-Pro]
    P --> PS[Peer Server]
    PS --> DB[(PostgreSQL: storage Datomic)]
    T[Transactor Datomic] --> DB
    H[Controlador independente] -.-> J
    H -.-> N
```

| Componente | Responsabilidade |
| --- | --- |
| Node.js + ClojureScript | Router, sessão WhatsApp, adaptadores, filas de entrada/entrega e integrações externas |
| JavaScript/CommonJS | Apresentação, imagens, catálogo, clientes HTTP, instrumentação e dashboard |
| JVM Clojure (Java 21) | Casos de uso, regras de negócio, invariantes, transações, eventos e outbox |
| Datomic Pro + Client-Pro | Fonte de verdade dos dados de Pokémon e plataforma, consultas e histórico transacional |
| PostgreSQL | Storage SQL/KVS do Datomic; não é um banco de negócio paralelo |
| Controlador local | Verificação independente de autoridade e saúde; bloqueio de escrita/liberação em estado incerto |

As responsabilidades são separadas mesmo quando os componentes residem na mesma VPS. Novas regras de Pokémon entram no domínio JVM; texto, imagens e integração com o WhatsApp entram nos adaptadores de apresentação. O domínio não depende de Chromium, HTTP ou detalhes de storage. O uso de eventos e outbox é pragmático: Kafka não é requisito da arquitetura atual.

Leia também as [fronteiras do jogo](docs/pokemon-code-boundaries.md), o [mapa do repositório](https://github.com/caioclavico/odisseu-zapbot/blob/dev/docs/architecture/estrutura-repositorio.md) e o [ADR de arquitetura e eventos](https://github.com/caioclavico/odisseu-zapbot/blob/dev/docs/architecture/adr-001-event-driven.md).

### Dados e migração

A produção utiliza Datomic Pro com armazenamento PostgreSQL privado, em substituição ao caminho anterior baseado em Cassandra e ao runtime A6 com Datomic Local. A migração preservou estado e histórico transacional dos dois bancos, com exportação, replay, comparação de paridade, verificação de identidade e uma virada protegida para manter apenas um writer autorizado.

- **Pokémon:** saves, treinadores, batalhas, coleção, inventário, progressão, recompensas, eventos e demais regras de jogo.
- **Plataforma:** estado durável das funcionalidades do bot, como grupos, participantes, lembretes, enquetes e demais registros da aplicação.

A sessão autenticada do WhatsApp é mantida separadamente do banco. Backups, restauração e reconciliação de dados precisam preservar tanto os registros quanto a autoridade de escrita. Datomic Local continua útil para testes isolados; Cassandra e o antigo serviço Pokémon são mantidos para reprodução e recuperação histórica, não como fonte de verdade da produção.

## Infraestrutura, deploy e observabilidade

A produção foi migrada para uma VPS Contabo (6 vCPU, 12 GB RAM), com serviços Docker isolados, volumes persistentes, comunicação privada e segredos montados por arquivo. O PostgreSQL, o Peer e o Transactor não devem ser expostos à internet. A origem GCP foi desligada e isolada do armazenamento antes da autorização da Contabo.

### Publicação pelo painel privado

O fluxo separa aprovação de código e publicação efetiva:

1. PR e CI validam a revisão; a `master` contém a candidata aprovada.
2. A VPS prepara uma imagem candidata a partir do artefato verificado, sem iniciar o bot.
3. A etapa de provas verifica imagens, backup criptografado e restauração isolada com paridade. A imagem anterior é preservada e testada offline.
4. Um plano assinado e de validade curta vincula revisão, topologia, imagens e provas; o proprietário confirma uma única publicação no painel.
5. O executor local drena o writer, preserva o checkpoint e um novo backup, bloqueia a sessão, readmite a candidata, testa a topologia congelada e libera apenas a autoridade autorizada.
6. A conclusão exige WhatsApp `READY`, recibo assinado e telemetria atualizada. Uma falha preservada bloqueia uma nova tentativa: reconciliar antes de continuar, nunca reaplicar um backup antigo sobre novas transações.

A primeira publicação real da `0.24.4` pelo painel Contabo comprovou esse fluxo, sem anúncio e sem comandos locais durante a execução (6min30s entre solicitação e recibo). A publicação homologada foi uma troca apenas do Node, preservando o writer e os volumes. Esse marco não garante deploy arbitrário de JVM/schema, rollback automático ou publicação com anúncio; estas capacidades exigem seus próprios testes e autorização. Um plano de release é de uso único, não uma autorização permanente.

Os anúncios, quando a capacidade correspondente for homologada, devem ser opção explícita e somente após READY, limitados aos grupos com atividade confirmada nos últimos sete dias e às preferências de cada grupo. Sem anúncio é o padrão.

**Atenção:** não aplique `docker compose up`/`down -v`, resets, scripts antigos de GCP/Oracle ou restaurações diretamente na produção. O [Compose canônico Contabo](https://github.com/caioclavico/odisseu-zapbot/blob/dev/deploy/contabo-datomic-pro/compose.yaml) documenta a infraestrutura de homologação sintética, e não substitui o executor de produção. Consulte o [contrato do deploy web](https://github.com/caioclavico/odisseu-zapbot/blob/dev/deploy/contabo-datomic-pro/runtime/web-deploy/README.md), o [inventário de infraestrutura](docs/odisseu-container-inventory.md) e o [guia da janela A6](docs/a6-auto-deploy.md) como referências técnicas, observando os respectivos marcos históricos.

### Telemetria privada

- Saúde do WhatsApp, versão instalada, CPU total e load average da VPS, memória e métricas dos processos Node/Chromium.
- Atividade e recordes de usuários e grupos, amostras de comandos, dados agregados Pokémon, recursos e GC quando disponíveis.
- Acesso administrativo privado; exportação agregada e assinada. Não publicar chaves, tokens, identificadores brutos, conteúdo de mensagens, sessão ou dados isolados de jogadores.
- Contagens com cobertura parcial são limites inferiores de identidades confirmadas, não totais estimados arbitrariamente. Veja [identidades da telemetria](docs/telemetria-identidades.md).

### Performance: o que foi medido

Em ensaio sintético documentado, com **80 treinadores e 20 grupos**, duas baterias concluíram **2.110 de 2.110 comandos**, sem erros de infraestrutura ou descarte. O p95 local a 10 comandos/s ficou entre **397 e 453 ms**; em burst de 20 comandos/s, entre **523 e 555 ms**. As ondas de 30 e 80 comandos terminaram em aproximadamente 1,45 s e 2,92 s respectivamente, incluindo recusas válidas por regra do jogo. O teste usa Datomic Local, bridge e apresentação Node; não mede a entrega real do WhatsApp nem garante capacidade de produção Contabo.

Relatório, metodologia e dados brutos: [benchmark de carga](https://github.com/caioclavico/odisseu-zapbot/blob/dev/docs/benchmark-carga-pokemon.md) e [métricas de performance](docs/performance-metrics.md).

## Desenvolvimento local

### Requisitos

- Node.js (o pacote exige `>=18`; use a versão testada no CI, Node 22, ou a versão homologada para o ambiente).
- npm, Java 21 e Clojure CLI; Shadow CLJS compila o bot para Node.
- Docker e Compose para ensaios de integração isolados, quando necessários.

Clone e instale as dependências em um ambiente de desenvolvimento separado:

```bash
git clone https://github.com/caioclavico/odisseu-zapbot.git
cd odisseu-zapbot
git switch dev
PUPPETEER_SKIP_DOWNLOAD=true npm ci
clojure -P
```

Não copie a `.env`, certificados, credenciais, sessões WhatsApp ou volumes de produção. O [.env.example](.env.example) documenta as opções da aplicação; não é uma configuração do host produtivo. Em testes, prefira fixtures e segredos fictícios. `PUPPETEER_SKIP_DOWNLOAD=true` é apropriado para testes sem Chromium; para homologar o transporte, use o navegador e o ambiente de teste aprovados.

### Testes e build

```bash
npm test
npm run test:http
npm run test:m4-jvm
clojure -M:smoke-datomic
clojure -M:test-fase1281
python3 -B -m unittest discover -s deploy/contabo-datomic-pro/runtime/web-deploy -p 'test_*.py'
npm run build
```

- `npm test` inclui regressões Node/CLJS: identidade, moderação, telemetria, apresentação, catálogo, eventos e fluxo de comandos.
- `deps.edn` concentra aliases Clojure de domínio, bridge, transações e testes de regressão em bases descartáveis.
- `npm run dev` observa e recompila o código; não inicia a sessão WhatsApp. `npm start` inicia o bot compilado e deve ser usado apenas em instância de desenvolvimento/homologação explicitamente isolada.
- CI valida alterações sem utilizar credenciais ou dados reais de produção. Veja [workflow CI/CD](.github/workflows/deploy.yml).

### Configuração e integrações

Utilize apenas credenciais próprias de teste nos provedores externos. As funcionalidades dependentes de APIs degradam quando o provedor está indisponível.

| Integração | Funcionalidade |
| --- | --- |
| [Gemini](https://aistudio.google.com/) e [Groq](https://console.groq.com/) | IA, perguntas, resumos e conteúdos dinâmicos; Groq é fallback opcional |
| [Spotify Web API](https://developer.spotify.com/) | Busca e recomendações de música |
| [TMDB](https://www.themoviedb.org/) | Filmes, gêneros e consultas de cinema |
| RSS, [AwesomeAPI](https://docs.awesomeapi.com.br/) e [wttr.in](https://wttr.in/) | Notícias, cotações e clima |

Leia [provedores de IA](docs/ai-providers.md) para limites, fallback e variáveis. Não coloque API keys no README, no Git ou nas imagens Docker.

## Organização do repositório

```text
src/
├── cljs/                 # Transporte WhatsApp, router e comandos CLJS
├── js/                   # Adapters, apresentação, eventos, catálogo, dashboard
├── clj/                  # Domínio, aplicação, bridges e infraestrutura Datomic
└── legacy/pokemon-service/ # Serviço Cassandra histórico independente
test/
├── cljs/                 # Testes ClojureScript
├── js/                   # Testes CJS/Node
└── clj/                  # Testes do domínio e integração JVM
deploy/contabo-datomic-pro/ # Infraestrutura, homologação e contrato do deploy
scripts/                   # Helpers de build, QA, migração e operação
docs/                      # ADRs, guias, relatórios e runbooks
artwork/                   # Ilustrações do projeto
```

Os paths acima descrevem a organização da `dev`. Imagens instaladas podem manter caminhos históricos por compatibilidade; não altere esses paths sem revisar consumidores, contratos e CI.

### Contribuições

Crie branches `feature/*`, `fix/*` ou `docs/*` a partir de `dev`, abra PRs com testes e deixe `master` para revisões candidatas aprovadas. Hotfixes podem partir de `master` e depois ser sincronizados com `dev`. Merge não é deploy. Consulte [CONTRIBUTING.md](CONTRIBUTING.md) e [issues](https://github.com/caioclavico/odisseu-zapbot/issues).

## Documentação e histórico

- [Arquitetura e ADRs](https://github.com/caioclavico/odisseu-zapbot/blob/dev/docs/architecture/README.md)
- [Fronteiras do jogo Pokémon](docs/pokemon-code-boundaries.md)
- [Infraestrutura Contabo / Datomic Pro](https://github.com/caioclavico/odisseu-zapbot/blob/dev/deploy/contabo-datomic-pro/README.md) (homologação e histórico técnico)
- [Fencing físico](https://github.com/caioclavico/odisseu-zapbot/blob/dev/docs/contabo-physical-fencing.md) e [admissão Pro](https://github.com/caioclavico/odisseu-zapbot/blob/dev/docs/contabo-pro-runtime-admission.md) (fundamentos e etapas históricas)
- [Contrato do painel de deploy](https://github.com/caioclavico/odisseu-zapbot/blob/dev/deploy/contabo-datomic-pro/runtime/web-deploy/README.md)
- [Eventos sazonais](docs/pokemon-eventos-sazonais-2026-2027.md)
- [Changelog da dev](https://github.com/caioclavico/odisseu-zapbot/blob/dev/CHANGELOG.md) e [histórico da master](https://github.com/caioclavico/odisseu-zapbot/blob/master/CHANGELOG.md) — o estado publicado é confirmado pelo recibo/telemetria, não só pelo texto do changelog.
- [README anterior, preservado integralmente como referência histórica](docs/historico-readme-pre-contabo.md) — contém detalhes de versões antigas do jogo, Cassandra/Oracle, comandos e layout legados. Não usar como runbook de produção.

## Avisos e créditos

Projeto de fã, independente e não oficial. Pokémon e seus personagens pertencem aos respectivos titulares. O Odisseu não é afiliado à Nintendo, The Pokémon Company, Game Freak ou ao WhatsApp. A integração `whatsapp-web.js` é automação não oficial via navegador; existem riscos de restrição da conta. Respeite as regras dos grupos, as políticas dos serviços e a privacidade de participantes; não use para spam.

Desenvolvido por [Caio Clavico](https://github.com/caioclavico).
