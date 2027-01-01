;; Synthetic-only bridge composition. No production witness/authority code,
;; no access to existing databases. Host lab isolates the sole client process.
(require '[datomic.api :as peer] '[datomic.client.api :as d]
         '[clojure.string :as str] '[clojure.edn :as edn]
         '[pokemon.application.trainer :as trainer]
         '[pokemon.infrastructure.datomic.store :as store]
         '[pokemon.infrastructure.http.bridge :as bridge]
         '[pokemon.infrastructure.http.maintenance-gate :as gate]
         '[odisseu.platform.infrastructure.datomic.store :as platform])
(defn need [x] (when-not x (throw (ex-info "pro-lab-refused" {}))))
(defn secret [n]
  (let [v (str/trim (slurp (str "/run/secrets/" n)))]
    (need (re-matches #"[0-9a-f]{64}" v)) v))
(def names ["odisseu-synthetic-http-pokemon" "odisseu-synthetic-http-platform"])
(defn uri [n] (need (some #{n} names))
  (str "datomic:sql://" n "?jdbc:postgresql://postgres:5432/odisseu_staging?user=datomic_staging&password="
       (secret "datomic_password") "&sslmode=verify-full&sslrootcert=/run/secrets/pg_ca"))
(defn sha [v]
  (apply str (map #(format "%02x" (bit-and % 255))
    (.digest (java.security.MessageDigest/getInstance "SHA-256") (.getBytes (pr-str v) "UTF-8")))))
(defn native-proof [dbs mode]
  (let [[p q] dbs
        markers (if (= mode "cutover") #{"prior"} #{"prior" "candidate"})
        pids (set (map first (peer/q '[:find ?v :where [?e :operation-receipt/id ?v]] p)))
        qids (set (map first (peer/q '[:find ?v :where [?e :platform.op/id ?v]] q)))
        blocks (set (peer/q '[:find ?cid ?flag :where [?b :platform.block/chat ?c] [?c :platform.chat/id ?cid] [?b :platform.block/bot? ?flag]] q))
        pr (set (map #(str "single-host-lab-" % "-kit") markers))
        qr (set (map #(str "single-host-lab-" % "-block") markers))
        br (set (map #(vector (str "single-host-lab-" % "-platform") true) markers))]
    (need (= (set (filter #(str/starts-with? % "single-host-lab-") pids)) pr))
    (need (= (set (filter #(str/starts-with? % "single-host-lab-") qids)) qr))
    (need (= blocks br))
    [(mapv peer/basis-t dbs) (sha [(sort pids) (sort qids) (sort blocks)]) (sha (mapv #(.id ^datomic.Database %) dbs))]))
(try
  (need (= "1" (System/getenv "ODISSEU_DATOMIC_PRO_LAB_ONLY")))
  (case (first *command-line-args*)
    "bootstrap" (do
                 ;; This is fresh, randomized SQL storage with exact two names.
                 ;; Create-database is idempotent here; prove a usable empty
                 ;; application schema before allowing the first bridge.
                 (doseq [n names]
                   (let [deadline (+ (System/nanoTime) 120000000000)]
                     (loop []
                       (let [db (try (peer/create-database (uri n)) (peer/db (peer/connect (uri n)))
                                     (catch Exception _ nil))]
                         (if db
                           (doseq [ident [:player/key :platform.chat/id :odisseu.schema/migration-id]]
                             (need (empty? (peer/q '[:find ?e :in $ ?ident :where [?e :db/ident ?ident]] db ident))))
                           (do (need (< (System/nanoTime) deadline)) (Thread/sleep 2000) (recur)))))))
                 (println "PRO_LAB_TWO_DATABASES_CREATED"))
    "peer" (do (require 'datomic.peer-server)
               (apply (ns-resolve 'datomic.peer-server '-main)
                 (concat ["-h" "0.0.0.0" "-p" "8998" "-a" (str (secret "peer_access") "," (secret "peer_secret"))]
                         (mapcat #(vector "-d" (str % "," (uri %))) names)))
               @(promise))
    "bridge" (let [c (d/client {:server-type :peer-server :endpoint "bridge-peer:8998"
                              :access-key (secret "peer_access") :secret (secret "peer_secret") :validate-hostnames false})
                   [p q] (mapv #(d/connect c {:db-name %}) names)
                   mode (second *command-line-args*) s (store/make-store p)
                   g (gate/create "/state")
                   _ (need (contains? #{"initial" "restart"} mode))
                   _ (need (= (if (= mode "initial") :open :frozen) (:phase (gate/status g))))
                   ps (if (= mode "initial")
                        (do (trainer/bootstrap! s) (platform/make-store q))
                        (platform/->PlatformStore q))
                   h (bridge/start! {:host "127.0.0.1" :port 18090 :token (secret "bridge_http_token")
                                     :store s :platform-store ps :maintenance-dir "/state"
                                     :maintenance-token (secret "bridge_maintenance_token")
                                     :allow-private-bind false :allow-test-rng false :raid-auto-tick-enabled? false})]
               (need (:platform-enabled h))
               (.addShutdownHook (Runtime/getRuntime) (Thread. #(bridge/stop! h)))
               (println "PRO_LAB_BRIDGE_STARTED")
               @(promise))
    "observe" (let [mode (second *command-line-args*)
                    _ (need (contains? #{"cutover" "final"} mode))
                    dbs (mapv #(peer/db (peer/connect (uri %))) names)
                    v (native-proof dbs mode)]
                (spit "/backup/source.edn" (pr-str v))
                (println "PRO_LAB_NATIVE_SOURCE_OBSERVED" mode (first v) (second v)))
    "backup-one" (let [role (second *command-line-args*)
                        n (case role "core" (first names) "platform" (second names) (need false))]
                   (require 'datomic)
                   ((ns-resolve 'datomic '-main) "backup-db" (uri n) (str "file:/backup/" role)))
    "verify-one" (let [role (second *command-line-args*)
                        idx (case role "core" 0 "platform" 1 (need false))
                        t (nth (first (clojure.edn/read-string (slurp "/backup/source.edn"))) idx)
                        u (str "file:/backup/" role)]
                   (need (= [t] (mapv :t (:backups (peer/list-backups u)))))
                   (require 'datomic)
                   ((ns-resolve 'datomic '-main) "verify-backup" u "true" (str t)))
    "restore-one" (let [role (second *command-line-args*)
                         idx (case role "core" 0 "platform" 1 (need false))
                         t (nth (first (edn/read-string (slurp "/backup/source.edn"))) idx)]
                    (require 'datomic)
                    ((ns-resolve 'datomic '-main) "restore-db" (str "file:/backup/" role) (uri (nth names idx)) (str t)))
    "verify-restored" (let [mode (second *command-line-args*)
                             expected (edn/read-string (slurp "/backup/source.edn"))
                             dbs (mapv #(peer/db (peer/connect (uri %))) names)
                             actual (native-proof dbs mode)]
                         (need (= (subvec expected 0 2) (subvec actual 0 2)))
                         (println "PRO_LAB_INDEPENDENT_RESTORED_SQL_PASS" mode (first (first actual)) (second (first actual)) (second actual) (nth actual 2)))
    "native-identity" (let [dbs (mapv #(peer/db (peer/connect (uri %))) names)]
                        (println "PRO_LAB_NATIVE_IDENTITY_PASS" (sha (mapv #(.id ^datomic.Database %) dbs))))
    "read-backup" (let [mode (second *command-line-args*)
                        expected (clojure.edn/read-string (slurp "/backup/source.edn"))
                        ts (first expected)
                        copies (mapv #(peer/db (peer/connect (str "datomic:backup:file:/backup/" %1 "?t=" %2))) ["core" "platform"] ts)
                        dbs (mapv #(peer/db (peer/connect (uri %))) names)]
                    (need (= (subvec expected 0 2) (subvec (native-proof copies mode) 0 2)))
                    (need (= expected (native-proof dbs mode)))
                    (println "PRO_LAB_NATIVE_BACKUP_READ_PASS" mode (first ts) (second ts) (second expected) (nth expected 2)))
    (need false))
  (when-not (= "peer" (first *command-line-args*)) (System/exit 0))
  (catch Throwable e (println "PRO_LAB_CLJ_REFUSED" (.getSimpleName (class e))) (System/exit 2)))
