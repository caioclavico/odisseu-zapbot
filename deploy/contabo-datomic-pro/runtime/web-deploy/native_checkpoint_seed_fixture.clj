;; CI synthetic data only, no production URIs, identifiers or credentials.
(require '[datomic.api :as d])
(try
  (doseq [[role name] native-db-names]
    (let [uri (str "datomic:sql://" name "?jdbc:postgresql://127.0.0.1:5432/proofdb?user=datomic_proof_seed&sslmode=disable")]
      (k/need (d/create-database uri))
      (let [c (d/connect uri)]
        (try
          @(d/transact c [{:db/ident :fixture/id :db/valueType :db.type/string :db/cardinality :db.cardinality/one :db/unique :db.unique/identity}
                          {:db/ident :fixture/value :db/valueType :db.type/long :db/cardinality :db.cardinality/one}])
          @(d/transact c [{:fixture/id (str "synthetic-" role) :fixture/value 11}])
          @(d/transact c [[:db/add [:fixture/id (str "synthetic-" role)] :fixture/value 22]])
          (finally (d/release c))))))
  (shutdown-agents) (System/exit 0)
  (catch Throwable _ (println "FIXTURE_SEED_REFUSED") (shutdown-agents) (System/exit 2)))
