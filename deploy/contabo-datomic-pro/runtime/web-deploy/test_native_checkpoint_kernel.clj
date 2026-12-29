(require '[clojure.test :refer [deftest is run-tests]] '[odisseu.native-checkpoint-kernel :as k])
(deftest exact-native-typed-rows
  (let [r [0 10 "example" 100 true]
        q [0 10 "example" 101 false]
        base (k/observe-rows "current" [r q])]
    (is (= 2 (:count base)))
    (is (= base (k/observe-rows "current" [r q])))
    (is (not= base (k/observe-rows "history" [r q])))
    (is (not= base (k/observe-rows "current" [q r])))
    (is (not= base (k/observe-rows "current" [r r])))
    (is (not= base (k/observe-rows "current" [(assoc r 2 :example) q])))
    (is (not= (k/value-form 1) (k/value-form 1.0)))
    (is (= (k/value-form (byte-array [1 2 3])) (k/value-form (byte-array [1 2 3]))))
    (is (thrown? Exception (k/value-form (Object.))))
    (is (thrown? Exception (k/observe-rows "current" [])))))
(let [{:keys [fail error]} (run-tests)] (System/exit (if (zero? (+ fail error)) 0 2)))
