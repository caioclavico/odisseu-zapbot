;; One-shot full native checkpoint. This is NOT the continuous witness reader.
;; Run only via locally reviewed root coordinator on admitted read-only observer.
;; The source address, mount and role are fixed; no arbitrary URI or query.
(require '[clojure.string :as str] '[datomic.api :as d] '[odisseu.native-checkpoint-kernel :as k])
(import '[java.nio.file Files Paths LinkOption StandardOpenOption OpenOption]
        '[java.nio.charset StandardCharsets])
(defn secret-password []
  (let [p (Paths/get "/run/secrets/datomic_observer_password" (make-array String 0))
        nf (into-array LinkOption [LinkOption/NOFOLLOW_LINKS])]
    (k/need (and (Files/isRegularFile p nf) (= p (.toRealPath p nf))
                (= 0 (Files/getAttribute p "unix:uid" nf))))
    (with-open [in (Files/newInputStream p (into-array OpenOption [StandardOpenOption/READ LinkOption/NOFOLLOW_LINKS]))]
      (let [b (.readNBytes in 129) pw (str/trim (String. b StandardCharsets/US_ASCII))]
        (k/need (and (<= 1 (alength b) 128) (re-matches #"[0-9a-f]{64}" pw))) pw))))
(defn source-uri [name]
  (k/need (some #(= name (second %)) native-db-names))
  (str "datomic:sql://" name "?read-only=true#jdbc:postgresql://odisseu-final-postgres:5432/odisseu_final?user=datomic_final_observer&password="
       (secret-password) "&sslmode=verify-full&sslrootcert=/run/secrets/pg_ca"))
(defn observe-source []
  (let [conns (atom [])]
    (try
      (doseq [[_ name] native-db-names] (swap! conns conj (d/connect (source-uri name))))
      (let [before (mapv d/db @conns)
            proofs (mapv (fn [[role _] db] (native-proof role db)) native-db-names before)
            basis (fn [bs] (mapv #(vector (.id %) (d/basis-t %)) bs))
            prior (basis before)]
        ;; Release initial connections before independent fresh connections;
        ;; never ask the same read-only connection for a newer basis.
        (doseq [conn @conns] (d/release conn))
        (reset! conns [])
        (doseq [[_ name] native-db-names] (swap! conns conj (d/connect (source-uri name))))
        (k/need (= prior (basis (mapv d/db @conns))))
        (k/need (not= (:id (first proofs)) (:id (second proofs))))
        proofs)
      (finally (doseq [conn @conns] (d/release conn))))))
(try
  (let [[nonce] *command-line-args*]
    (k/need (and (= 1 (count *command-line-args*)) (re-matches #"[0-9a-f]{64}" nonce)))
    (let [ps (observe-source)]
      (println (str "NATIVE_CHECKPOINT_NONCE " nonce))
      (doseq [p ps] (println (native-line p)))
      (println "EXACT_NATIVE_SOURCE_CHECKPOINT_NO_RELEASE")
      (flush) (shutdown-agents) (System/exit 0)))
  (catch Throwable _ (println "NATIVE_SOURCE_CHECKPOINT_REFUSED_NO_RELEASE") (flush) (shutdown-agents) (System/exit 2)))
