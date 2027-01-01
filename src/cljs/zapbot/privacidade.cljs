(ns zapbot.privacidade
  (:require [zapbot.config :as config]))

(defn aviso []
  (str "🔒 *Aviso de privacidade do " config/bot-name "*\n\n"
       "Para funcionar, o bot recebe mensagens do grupo pelo WhatsApp. O resumo mantém uma janela temporária em memória de até 1.000 mensagens das últimas 48 horas. Não é um arquivo de conversas.\n\n"
       "Quando alguém pede " config/prefix "resuma, o texto selecionado é enviado à IA externa (Gemini ou Groq); nomes/IDs dos autores são substituídos por rótulos, mas o texto pode conter dados pessoais. O resultado é respondido neste chat.\n\n"
       "Admins podem desativar e descartar essa janela usando " config/prefix "bloquear resuma. Para reativar: " config/prefix "desbloquear resuma. Sem resumo, reporte bugs respondendo à mensagem específica.\n\n"
       "Identificadores de participantes, dados do jogo, preferências e relatórios de bugs são armazenados separadamente. Relatar um bug pode salvar o texto escolhido. O aplicativo e a sessão do próprio WhatsApp têm armazenamento e controles próprios.\n\n"
       "Consulte este aviso a qualquer momento com " config/prefix "privacidade."))
