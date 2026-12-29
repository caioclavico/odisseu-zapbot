;; One-shot full native checkpoint. This is NOT the continuous witness reader.
;; Run only via locally reviewed root coordinator on admitted read-only observer.
;; The source address, mount and role are fixed; no arbitrary URI or query.
(require '[clojure.string :as str] '[datomic.api :as d] '[odisseu.native-checkpoint-kernel :as k])
(import '[java.nio.file Files Paths LinkOption StandardOpenOption OpenOption]
        '[java.nio.charset StandardCharsets])
;; Only fixed phase and error-class labels may leave the failed scanner.
(def source-stage (atom "arguments"))
;; Host launches the pinned prefix BEFORE any Datomic namespace is loaded.
;; Never use println or the ordinary logger stream for source protocol rows.
(defn protocol-line [s] (.println ^java.io.PrintStream user/scanner-protocol-out ^String s))
(defn protocol-flush [] (.flush ^java.io.PrintStream user/scanner-protocol-out))
(defn stage! [s] (reset! source-stage s))
(defn safe-error-class [e]
  (cond
    (instance? OutOfMemoryError e) "memory"
    (instance? java.sql.SQLException e) "sql"
    (instance? java.nio.file.NoSuchFileException e) "missing-file"
    (instance? java.nio.file.AccessDeniedException e) "access-denied"
    (instance? java.io.IOException e) "io"
    (instance? clojure.lang.ExceptionInfo e)
    (if (= "unsupported_native_value" (.getMessage e)) "unsupported-native-value" "native-refusal")
    :else "other"))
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
      (doseq [[_ name] native-db-names]
        (stage! "credential-metadata")
        (let [uri (source-uri name)]
          (stage! "connect")
          (swap! conns conj (d/connect uri))))
      (stage! "database-identity")
      (let [before (mapv d/db @conns)
            proofs (mapv (fn [[role _] db] (native-proof role db stage!)) native-db-names before)
            basis (fn [bs] (mapv #(vector (.id %) (d/basis-t %)) bs))
            prior (basis before)]
        ;; Release initial connections before independent fresh connections;
        ;; never ask the same read-only connection for a newer basis.
        (stage! "release-connections")
        (doseq [conn @conns] (d/release conn))
        (reset! conns [])
        (doseq [[_ name] native-db-names]
          (stage! "credential-metadata")
          (let [uri (source-uri name)]
            (stage! "fresh-connect")
            (swap! conns conj (d/connect uri))))
        (stage! "fresh-basis")
        (k/need (= prior (basis (mapv d/db @conns))))
        (k/need (not= (:id (first proofs)) (:id (second proofs))))
        proofs)
      (finally (doseq [conn @conns] (d/release conn))))))
(try
  (let [[nonce] *command-line-args*]
    (k/need (and (= 1 (count *command-line-args*)) (re-matches #"[0-9a-f]{64}" nonce)))
    (let [ps (observe-source)]
      (stage! "output")
      (protocol-line (str "NATIVE_CHECKPOINT_NONCE " nonce))
      (doseq [p ps] (protocol-line (native-line p)))
      (protocol-line "EXACT_NATIVE_SOURCE_CHECKPOINT_NO_RELEASE")
      (protocol-flush) (shutdown-agents) (System/exit 0)))
  (catch Throwable e
    (protocol-line (str "NATIVE_SOURCE_CHECKPOINT_REFUSED_NO_RELEASE " @source-stage " " (safe-error-class e)))
    (protocol-flush) (shutdown-agents) (System/exit 2)))
