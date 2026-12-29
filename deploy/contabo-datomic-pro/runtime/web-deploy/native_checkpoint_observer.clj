;; Fixed read-only Pro observation. Functions accept only admitted immutable
;; DB values. The clone entrypoint opens loopback in network-none build; it
;; isn't a launcher for real or production databases.
(require '[clojure.string :as str] '[datomic.api :as d] '[odisseu.native-checkpoint-kernel :as k])
(def native-db-names [["pokemon" "odisseu-pokemon"] ["platform" "odisseu-platform"]])
(def schema-attrs [:db/ident :db/valueType :db/cardinality :db/index :db/unique :db/noHistory :db/isComponent :db/fulltext :db/tupleAttrs :db/tupleType :db/tupleTypes :db/doc])
(defn schema-datoms [db]
  (mapcat (fn [attr] (when-let [eid (d/entid db attr)] (d/datoms db :aevt eid))) schema-attrs))
(defn native-proof
  ([role db] (native-proof role db (fn [_] nil)))
  ([role db stage!]
   (k/need (some #(= role (first %)) native-db-names))
   (stage! "database-identity")
   (let [id (.id db) t (d/basis-t db)
         _ (stage! "schema")
         schema (k/observe-rows "schema" (schema-datoms db))
         _ (stage! "current")
         current (k/observe-rows "current" (d/datoms db :eavt))
         _ (stage! "history")
         history (k/observe-rows "history" (d/datoms (d/history db) :eavt))]
     (stage! "database-identity")
     (k/need (and (k/bounded-id? t) (pos? t)))
     {:role role :id id :id-sha256 (k/db-id-sha id) :basis t :schema schema :current current :history history})))
(defn native-line [p]
  (str/join " " (concat ["NATIVE_CHECKPOINT_DB" (:role p) (:id-sha256 p) (:basis p)]
                        (mapcat (fn [scope] [(get-in p [scope :count]) (get-in p [scope :sha256])]) [:schema :current :history]))))
(defn clone-uri [name]
  (k/need (some #(= name (second %)) native-db-names))
  ;; No TLS/secret here by design: the only endpoint is an isolated build
  ;; namespace loopback. Restored PostgreSQL is disposable, not source.
  (str "datomic:sql://" name "?read-only=true#jdbc:postgresql://127.0.0.1:5432/proofdb?user=datomic_proof_observer&sslmode=disable"))
(defn observe-clone []
  (mapv (fn [[role name]]
          (let [conn (d/connect (clone-uri name))]
            (try
              (let [before (d/db conn) proof (native-proof role before) after (d/db conn)]
                (k/need (= [(.id before) (d/basis-t before)] [(.id after) (d/basis-t after)]))
                proof)
              (finally (d/release conn))))) native-db-names))
(when (= (vec *command-line-args*) ["isolated-clone-only-v1"])
  (try
    (k/need (= "true" (System/getenv "ODISSEU_NATIVE_CLONE_ONLY")))
    (let [ps (observe-clone)]
      (k/need (not= (:id (first ps)) (:id (second ps))))
      (doseq [p ps] (println (native-line p)))
      (println "EXACT_NATIVE_DATOMIC_CLONE_PROBE_NO_RELEASE")
      (flush) (shutdown-agents) (System/exit 0))
    (catch Throwable _ (println "NATIVE_CLONE_REFUSED_NO_RELEASE") (flush) (shutdown-agents) (System/exit 2))))
