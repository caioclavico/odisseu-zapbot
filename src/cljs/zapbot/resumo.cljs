(ns zapbot.resumo
  "Comando !resuma - resume as últimas mensagens do chat usando a API Gemini."
  (:require [promesa.core :as p]
            [clojure.string :as str]
            [zapbot.config :as config]
            [zapbot.historico :as historico]
            [zapbot.gemini :as gemini]
            [zapbot.privacidade :as privacidade]))

(defn- comando? [texto]
  (str/starts-with? (str/trim (or texto "")) config/prefix))

(defn montar-transcricao [mensagens]
  ;; Identificadores e nomes não entram no prompt como metadados do autor.
  ;; O próprio texto ainda pode conter informações pessoais; aviso explícito.
  (let [falantes (atom {})]
    (->> mensagens
         (remove (fn [{:keys [corpo]}] (or (str/blank? corpo) (comando? corpo))))
         (map (fn [{:keys [speaker autor corpo]}]
                (let [chave (or speaker autor "desconhecido")
                      n (or (get @falantes chave)
                            (let [n (inc (count @falantes))]
                              (swap! falantes assoc chave n)
                              n))]
                  (str "Participante " n ": " corpo))))
         (str/join "\n"))))

(defn- inicio-do-dia []
  (let [agora (js/Date.)]
    (.setHours agora 0 0 0 0)
    (.getTime agora)))

(defn- inicio-periodo [periodo]
  (let [p (str/lower-case (str/trim (or periodo "")))
        agora (.now js/Date)]
    (cond
      (or (str/blank? p) (= p "tudo")) nil
      (contains? #{"hoje" "dia"} p) (inicio-do-dia)
      (= p "ontem") (- (inicio-do-dia) (* 24 60 60 1000))
      :else (when-let [[_ numero unidade] (re-matches #"(\d+)\s*(m|min|mins|minuto|minutos|h|hora|horas|d|dia|dias)" p)]
              (let [multiplicador (if (contains? #{"m" "min" "mins" "minuto" "minutos"} unidade)
                                    (* 60 1000)
                                    (if (contains? #{"h" "hora" "horas"} unidade)
                                      (* 60 60 1000)
                                      (* 24 60 60 1000)))]
                (- agora (* (js/parseInt numero 10) multiplicador)))))))

(defn- filtrar-periodo [mensagens periodo]
  (let [inicio (inicio-periodo periodo)]
    (cond
      (nil? inicio) mensagens
      (= "ontem" (str/lower-case (str/trim periodo)))
      (filter #(and (>= (or (:em %) 0) inicio)
                    (< (or (:em %) 0) (inicio-do-dia))) mensagens)
      :else (filter #(>= (or (:em %) 0) inicio) mensagens))))

(defn- gerar-resumo [message token transcricao]
  (-> (gemini/gerar-texto
       (str "Resuma em português, de forma objetiva e em poucos parágrafos, "
            "a conversa de WhatsApp abaixo:\n\n" transcricao))
      (p/then (fn [resumo]
                (cond
                  (not (historico/janela-ativa? message token)) nil
                  resumo (str "📝 *Resumão do tio " config/bot-name "*\n\n" resumo
                              "\n\n🔒 IA externa · janela temporária de até 48h. Mais: " config/prefix "privacidade")
                  :else "⚠️ IA temporariamente indisponível. Tente novamente em instantes.")))
      (p/catch (fn [err]
                 (js/console.error "Erro ao gerar resumo.")
                 "⚠️ IA temporariamente indisponível. Tente novamente em instantes."))))

(defn resumir-chat
  "Resume o histórico disponível. Períodos aceitos: 30m, 8h, 2d, hoje e ontem."
  [message periodo]
  (cond
    (= "privacidade" (str/lower-case (str/trim (or periodo "")))) (p/resolved (privacidade/aviso))
    (not (gemini/disponivel?))
    (p/resolved
     (str "⚠️ Comando indisponível: configure GEMINI_API_KEY ou GROQ_API_KEY no .env "
          "(chave gratuita em https://aistudio.google.com/apikey)."))
    :else
    (let [periodo-valido? (or (str/blank? (or periodo "")) (= "tudo" (str/lower-case (str/trim periodo))) (inicio-periodo periodo))
          token (historico/token-janela message)
          transcricao (montar-transcricao (filtrar-periodo (historico/obter message) periodo))]
      (if-not periodo-valido?
        (p/resolved "❓ Período inválido. Use, por exemplo: !resuma 30m, !resuma 8h, !resuma hoje ou !resuma ontem.")
      (if (str/blank? transcricao)
        (p/resolved
         (str "❓ Ainda não tenho mensagens suficientes desse chat para resumir "
              "(até 1.000 mensagens das últimas 48h, enquanto o resumo estiver ativo)."))
        (when (historico/janela-ativa? message token)
          (gerar-resumo message token transcricao)))))))
