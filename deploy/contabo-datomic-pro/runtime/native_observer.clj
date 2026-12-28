;; Persistent native read-only basis reader. The independent controller issues
;; a fresh random nonce from a root-owned read-only request mount. Only IDs
;; and basis numbers are emitted; no data, queries, writes or signing.
(require '[clojure.string :as str] '[datomic.api :as d])
(import '[java.nio.file Files Paths LinkOption OpenOption StandardOpenOption StandardCopyOption]
        '[java.nio.file.attribute FileAttribute PosixFilePermissions]
        '[java.nio.charset StandardCharsets])

(defn need [x] (when-not x (throw (ex-info "native_observer_refused" {}))))
(defn path [s] (Paths/get s (make-array String 0)))
(def nofollow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))
(def request (path "/proof-input/request.txt"))
(def output (path "/proof-output"))
(defn bounded [p limit]
  (need (and (Files/isRegularFile p nofollow) (= p (.toRealPath p nofollow))
             (= 0 (Files/getAttribute p "unix:uid" nofollow))))
  (with-open [in (Files/newInputStream p (into-array OpenOption [StandardOpenOption/READ LinkOption/NOFOLLOW_LINKS]))]
    (let [b (.readNBytes in (inc limit))]
      (need (<= 1 (alength b) limit))
      (String. b StandardCharsets/US_ASCII))))
(defn uri [name]
  (let [pw (str/trim (bounded (path "/run/secrets/datomic_observer_password") 128))]
    (need (re-matches #"[0-9a-f]{64}" pw))
    (str "datomic:sql://" name "?read-only=true#jdbc:postgresql://odisseu-final-postgres:5432/odisseu_final?user=datomic_final_observer&password="
         pw "&sslmode=verify-full&sslrootcert=/run/secrets/pg_ca")))
(defn observe [name]
  ;; A new native read-only connection is acquired and released for each
  ;; observation. Never use a cached connection timestamp or Client Pro basis.
  (let [conn (d/connect (uri name))]
    (try
      (let [db (d/db conn) t (d/basis-t db) id (.id db)]
        (need (and (integer? t) (pos? t) (string? id)
                   (re-matches #"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}" id)))
        [id t])
      (finally (d/release conn)))))
(defn publish [nonce]
  (let [[pid pt] (observe "odisseu-pokemon")
        [qid qt] (observe "odisseu-platform")
        _ (need (not= pid qid))
        raw (.getBytes (str "nonce=" nonce "\npokemon-db-id=" pid "\npokemon-db-basis=" pt
                            "\nplatform-db-id=" qid "\nplatform-db-basis=" qt "\n")
                       StandardCharsets/US_ASCII)
        dest (.resolve output (str nonce ".txt"))
        tmp (Files/createTempFile output ".response-" ".tmp"
                                  (into-array FileAttribute [(PosixFilePermissions/asFileAttribute
                                                               (PosixFilePermissions/fromString "rw-------"))]))]
    (try
      (Files/write tmp raw (into-array OpenOption [StandardOpenOption/WRITE StandardOpenOption/TRUNCATE_EXISTING]))
      (need (not (Files/exists dest nofollow)))
      (Files/move tmp dest (into-array java.nio.file.CopyOption [StandardCopyOption/ATOMIC_MOVE]))
      (finally (Files/deleteIfExists tmp)))))
(try
 (need (empty? *command-line-args*))
 (need (and (Files/isDirectory output nofollow) (= output (.toRealPath output nofollow))))
 (let [ready (.resolve output "ready.txt")]
   (Files/createFile ready (into-array FileAttribute [(PosixFilePermissions/asFileAttribute (PosixFilePermissions/fromString "rw-------"))]))
   (Files/writeString ready "READY_NO_AUTHORITY\n" (into-array OpenOption [StandardOpenOption/WRITE])))
 (println "NATIVE_OBSERVER_READY_NO_AUTHORITY")
 (flush)
 (loop [prior nil]
   (let [next-prior
         (if (Files/exists request nofollow)
           (let [raw (bounded request 80)
                 [_ nonce] (re-matches #"nonce=([0-9a-f]{64})\n" raw)]
             (need nonce)
             (when (not= prior nonce) (publish nonce))
             nonce)
           prior)]
     (Thread/sleep 100)
     (recur next-prior)))
 (catch Throwable _
   (println "NATIVE_OBSERVER_REFUSED_NO_AUTHORITY")
   (flush) (shutdown-agents) (System/exit 2)))
