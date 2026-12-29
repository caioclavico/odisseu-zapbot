;; Only disposable Datomic Local. Never access configured production DBs.
(require '[clojure.edn :as edn] '[clojure.java.io :as io] '[clojure.set :as set]
         '[datomic.client.api :as d])
(defn need [p] (when-not p (throw (ex-info "JVM_SCHEMA_FIXTURE_REFUSED" {}))))
(defn migration [f] (let [v (edn/read-string {:readers {} :default (fn [& _] (throw (ex-info "tag-refused" {})))} (slurp f))]
                      (need (vector? v)) v))
(defn files [root role]
  (let [dir (io/file root "migrations" role)
        xs (sort-by #(.getName %) (filter #(.isFile %) (.listFiles dir)))]
    (need (seq xs)) xs))
(def allowed #{:db/ident :db/valueType :db/cardinality :db/doc})
(defn additive! [db rows]
  (need (seq rows))
  (doseq [row rows]
    (need (and (map? row) (set/subset? (set (keys row)) allowed)
               (every? #(contains? row %) [:db/ident :db/valueType :db/cardinality])
               (qualified-keyword? (:db/ident row))
               (not (contains? #{"db" "db.type" "db.cardinality" "db.unique" "fixture"} (namespace (:db/ident row))))
               (contains? #{:db.type/string :db.type/long :db.type/boolean :db.type/keyword :db.type/uuid
                            :db.type/instant :db.type/ref :db.type/double :db.type/bigdec} (:db/valueType row))
               (contains? #{:db.cardinality/one :db.cardinality/many} (:db/cardinality row))
               (or (not (contains? row :db/doc)) (string? (:db/doc row)))
               (empty? (d/q '[:find ?e :in $ ?ident :where [?e :db/ident ?ident]] db (:db/ident row))))))
  (need (= (count rows) (count (set (map :db/ident rows))))))
(defn exercise [previous candidate]
  (doseq [role ["pokemon" "platform"]]
    (let [before (files previous role) after (files candidate role)
          storage (.toString (java.nio.file.Files/createTempDirectory "jvm-schema-local-" (make-array java.nio.file.attribute.FileAttribute 0)))
          client (d/client {:server-type :datomic-local :system (str "local-" (java.util.UUID/randomUUID)) :storage-dir storage})
          n "synthetic"
          _ (d/create-database client {:db-name n})
          c (d/connect client {:db-name n})]
      (need (<= (count before) (count after)))
      (doseq [[a b] (map vector before after)]
        (need (and (= (.getName a) (.getName b)) (= (slurp a) (slurp b))))
        (d/transact c {:tx-data (migration a)}))
      (d/transact c {:tx-data [{:db/ident :fixture/key :db/valueType :db.type/string :db/cardinality :db.cardinality/one :db/unique :db.unique/identity}
                                {:db/ident :fixture/value :db/valueType :db.type/long :db/cardinality :db.cardinality/one}]})
      (d/transact c {:tx-data [{:fixture/key "synthetic" :fixture/value 7}]})
      (let [prior (d/pull (d/db c) [:fixture/key :fixture/value] [:fixture/key "synthetic"])]
        ;; No historical attr edits/retractions or application-data backfill.
        (doseq [f (drop (count before) after)]
          (let [rows (migration f)]
            (additive! (d/db c) rows)
            (d/transact c {:tx-data rows})
            (doseq [r rows]
              (need (= (:db/ident r) (:db/ident (d/pull (d/db c) [:db/ident] [:db/ident (:db/ident r)])))))))
        (need (= prior (d/pull (d/db c) [:fixture/key :fixture/value] [:fixture/key "synthetic"])))
        ;; Retained old read/write semantics after additive migration; no schema downgrade.
        (d/transact c {:tx-data [[:db/add [:fixture/key "synthetic"] :fixture/value 8]]})
        (need (= 8 (:fixture/value (d/pull (d/db c) [:fixture/value] [:fixture/key "synthetic"])))))
      (d/delete-database client {:db-name n}))))
(try
  (need (= 2 (count *command-line-args*)))
  (apply exercise *command-line-args*)
  (println "JVM_SCHEMA_LOCAL_APPEND_ONLY_SYNTHETIC_PASS")
  (shutdown-agents) (System/exit 0)
  (catch Throwable e (println "JVM_SCHEMA_LOCAL_REFUSED" (.getName (class e))) (shutdown-agents) (System/exit 2)))
