(ns zapbot.privacidade-test
  (:require [cljs.test :refer-macros [deftest is async]]
            [clojure.string :as str]
            [zapbot.config :as config]
            [zapbot.bloqueio :as bloqueio]
            [zapbot.historico :as historico]
            [zapbot.privacidade :as privacidade]
            [zapbot.resumo :as resumo]
            [zapbot.router :as router]
            [zapbot.gemini :as gemini]))

(deftest transcricao-pseudonimiza-metadados-e-ignora-comandos
  (let [texto (resumo/montar-transcricao [{:speaker "111@c.us" :autor "Nome Privado" :corpo "olá"}
                                        {:speaker "222@lid" :autor "Outro Nome" :corpo "tudo bem"}
                                        {:speaker "111@c.us" :autor "Nome Privado" :corpo "sim"}
                                        {:speaker "333@c.us" :corpo "!resuma"}])]
    (is (= "Participante 1: olá\nParticipante 2: tudo bem\nParticipante 1: sim" texto))
    (is (not (re-find #"Nome Privado|Outro Nome|@lid|@c.us|!resuma" texto)))))

(deftest aviso-declara-limites-destino-e-controles
  (let [texto (privacidade/aviso)]
    (is (every? #(str/includes? texto %) ["1.000" "48 horas" "Gemini ou Groq" "bloquear resuma" "relatórios de bugs" "sessão do próprio WhatsApp"]))))

(deftest alias-de-resumo-respeita-bloqueio-canonico
  (async done
    (let [chamadas (atom 0)
          saidas (with-redefs [config/prefix "!"
                               bloqueio/bot-bloqueado? (constantly false)
                               bloqueio/resumo-bloqueado? (constantly true)
                               resumo/resumir-chat (fn [& _] (swap! chamadas inc) (js/Promise.resolve "não"))]
                   (mapv #(router/processar #js {:from "chat@g.us" :body %}) ["!resuma" "!resumo" "!resumir" "!resume"]))]
      (-> (js/Promise.all (clj->js saidas))
          (.then (fn [resultados]
                   (is (zero? @chamadas))
                   (is (every? #(str/includes? % "!resuma está bloqueado") (js->clj resultados)))))
          (.catch (fn [_] (is false "falha no teste do roteador")))
          (.finally done)))))

(deftest bloqueio-real-invalida-janela-sem-afetar-outro-chat
  (async done
    (let [cid "privacy-lab-1@g.us" other "privacy-lab-2@g.us"
          m (fn [chat body] #js {:fromMe true :to chat :from "synthetic-bot@c.us" :body body})
          state-antigo @bloqueio/estado]
      (historico/limpar-chat! cid)
      (historico/limpar-chat! other)
      (-> (js/Promise.all #js [(historico/registrar! (m cid "texto sintético A"))
                                (historico/registrar! (m other "texto sintético B"))])
          (.then (fn [_]
                   (is (= ["texto sintético A"] (mapv :corpo (historico/obter (m cid "!resuma")))))
                   (let [old-token (historico/token-janela (m cid "!resuma"))]
                     ;; Simula aplicação do estado persistido, não escreve banco.
                     ;; Alias legado deve proteger todas as grafias.
                     (swap! bloqueio/estado assoc cid {:bot? false :comandos #{"resume"}})
                     (is (bloqueio/resumo-bloqueado? cid))
                     (is (empty? (historico/obter (m cid "!resuma"))))
                     (is (not (historico/janela-ativa? (m cid "!resuma") old-token)))
                     (is (= ["texto sintético B"] (mapv :corpo (historico/obter (m other "!resuma")))))
                     (historico/registrar! (m cid "não acumular")))))
          (.then (fn [_]
                   (swap! bloqueio/estado dissoc cid)
                   (is (empty? (historico/obter (m cid "!resuma"))))
                   (historico/registrar! (m cid "nova janela"))))
          (.then (fn [_]
                   (is (= ["nova janela"] (mapv :corpo (historico/obter (m cid "!resuma")))))))
          (.catch (fn [_] (is false "falha no teste de retenção")))
          (.finally (fn []
                      (reset! bloqueio/estado state-antigo)
                      (historico/limpar-chat! cid)
                      (historico/limpar-chat! other)
                      (done)))))))

(deftest resposta-da-ia-pendente-nao-sai-depois-de-bloquear-e-reativar
  (async done
    (let [cid "privacy-lab-inflight@g.us"
          m #js {:fromMe true :to cid :from "bot-test@c.us" :body "texto fictício"}
          antigo @bloqueio/estado
          resolver (atom nil)
          chamada (atom nil)
          provedor (js/Promise. (fn [res _] (reset! resolver res)))]
      (historico/limpar-chat! cid)
      (-> (historico/registrar! m)
          (.then (fn [_]
                   (let [r (with-redefs [gemini/disponivel? (constantly true)
                                         gemini/gerar-texto (fn [prompt] (reset! chamada prompt) provedor)]
                             (resumo/resumir-chat m ""))]
                     (is (str/includes? @chamada "Participante 1: texto fictício"))
                     (is (not (str/includes? @chamada "bot-test@c.us")))
                     (swap! bloqueio/estado assoc cid {:bot? false :comandos #{"resuma"}})
                     (swap! bloqueio/estado dissoc cid)
                     (@resolver "conteúdo da resposta não deve retornar")
                     r)))
          (.then (fn [resultado] (is (nil? resultado))))
          (.catch (fn [_] (is false "falha no resumo in-flight")))
          (.finally (fn []
                      (reset! bloqueio/estado antigo)
                      (historico/limpar-chat! cid)
                      (done)))))))
