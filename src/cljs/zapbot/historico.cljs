(ns zapbot.historico
  "Guarda em memória as últimas mensagens e os participantes conhecidos de
  cada chat, para o !resuma e o !sorteio. Evita usar chat.fetchMessages()/
  message.getChat()/chat.participants, que dependem de um serializador
  interno do WhatsApp Web (getChatModel) instável e sujeito a quebrar sem
  aviso (erro genérico \"r: r\").
  Os participantes conhecidos (nomes/ids) são persistidos via
  zapbot.armazenamento (produção) ou Datomic (staging PLATFORM_ADAPTER=datomic);
  o histórico de mensagens (resumo e contexto de bug) fica em RAM por até 48h.
  Bloquear resumo ou bot descarta a janela; participantes são separados."
  (:require [promesa.core :as p]
            [clojure.string :as str]
            [zapbot.armazenamento :as armazenamento]
            [zapbot.platform-jvm :as platform]
            [zapbot.telemetria :as telemetria]
            [zapbot.bloqueio :as bloqueio]))

(def ^:private janela-impl (js/require "../src/js/events/dispatch/history-window.cjs"))
(defonce ^:private janela (.createHistoryWindow janela-impl))

(defn limpar-chat! [cid] (.clear janela cid))
(bloqueio/registrar-resumo-block-hook! limpar-chat!)

;; Remove referências aos dados expirados mesmo sem atividade no chat. Leituras
;; e gravações também verificam a idade, sem aguardar este timer.
(defonce ^:private limpeza-timer
  (let [timer (js/setInterval #(.sweep janela) 60000)]
    (.unref timer)
    timer))
(defonce ^:private participantes
  (atom (or (when-not (platform/enabled?)
              (armazenamento/obter "participantes"))
            {})))
(def ^:private ^js filas (js/require "../src/js/events/dispatch/odisseu-history-queue.cjs"))
(defonce ^:private ^js fila-registros (.createHistoryQueue filas))

(when-not (platform/enabled?)
  (armazenamento/registrar! "participantes" participantes))

(defn- chat-id [message]
  (if (.-fromMe message) (.-to message) (.-from message)))

(defn- participante-id [message]
  (or (.-author message) (.-from message)))

(defn- rotulo-autor [message]
  (if (.-fromMe message)
    (p/resolved "Você")
    (-> (.getContact message)
        (p/then (fn [c] (or (.-pushname c) (.-name c) (.-number c) "Alguém")))
        (p/catch (fn [_] "Alguém")))))

(defn hidratar-datomic!
  []
  (when (platform/enabled?)
    (platform/hydrate-participants! participantes)))

(defn- persistir-participante! [cid pid nome message]
  (if (platform/enabled?)
    (let [msg-id (or (some-> message .-id .-_serialized)
                     (str cid ":" pid ":" (.now js/Date)))
          op (str "participant:" msg-id)]
      (-> (platform/upsert-participant! cid pid nome op)
          (p/then (fn [_]
                    (swap! participantes update cid (fnil assoc {}) pid nome)
                    true))
          (p/catch (fn [err]
                     (js/console.error "participantes(datomic): falha ao upsert (fail-closed):" err)
                     ;; Não derruba o pipeline de mensagens; cache local já tem o nome.
                     false))))
    (do
      (swap! participantes update cid (fnil assoc {}) pid nome)
      (armazenamento/salvar! "participantes" @participantes)
      (p/resolved true))))

(defn registrar!
  "Adiciona a mensagem ao histórico do chat e, se não for do próprio bot,
  registra quem mandou como participante conhecido do chat."
  [message]
  (when-not (str/blank? (.-body message))
    (let [id (chat-id message)
          entrada-em (.now js/Date)
          token (when-not (bloqueio/resumo-bloqueado? id) (.begin janela id))
          registrar-no-chat
          (fn []
            (-> (telemetria/medir! "historyContact" #(rotulo-autor message))
                (p/then
                  (fn [autor]
                    (when (and token (not (bloqueio/resumo-bloqueado? id)))
                      (.append janela id token
                               #js {:id (some-> message .-id .-_serialized)
                                    :autor autor :speaker (participante-id message)
                                    :corpo (.-body message) :em entrada-em}))
                    (if (.-fromMe message)
                      true
                      (telemetria/medir! "historyPersist"
                        #(persistir-participante! id (participante-id message) autor message)))))))]
      (-> (.enqueue fila-registros id registrar-no-chat
                    (telemetria/observar-duracao "historyQueue"))
          (p/catch (fn [_] nil))))))


(defn obter
  "Retorna o histórico (vetor de {:autor :corpo}) do chat da mensagem dada."
  [message]
  (let [cid (chat-id message)]
    (if (bloqueio/resumo-bloqueado? cid)
      (do (limpar-chat! cid) [])
      (js->clj (.read janela cid) :keywordize-keys true))))

(defn token-janela [message]
  (when-not (bloqueio/resumo-bloqueado? (chat-id message))
    (.current janela (chat-id message))))

(defn janela-ativa? [message token]
  (let [cid (chat-id message)]
    (and (not (bloqueio/resumo-bloqueado? cid)) (.valid janela cid token))))

(defn mensagem-anterior
  "Retorna a mensagem que precedeu `message` no histórico do chat. Exclui a
  própria mensagem pelo ID quando ela já tiver sido registrada pelo listener."
  [message]
  (let [id-atual (some-> message .-id .-_serialized)
        itens (obter message)
        itens (if id-atual
                (remove #(= id-atual (:id %)) itens)
                (if (= (.-body message) (:corpo (last itens))) (butlast itens) itens))]
    (last itens)))

(defn participantes-conhecidos
  "Retorna os participantes conhecidos do chat (vetor de {:id :nome}),
  vistos desde que o bot foi ligado (e hidratados do store em staging)."
  [message]
  (mapv (fn [[id nome]] {:id id :nome nome})
        (get @participantes (chat-id message) {})))
