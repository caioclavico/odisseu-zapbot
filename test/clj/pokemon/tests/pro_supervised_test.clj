(ns pokemon.tests.pro-supervised-test
  (:require [clojure.test :refer [deftest is]]
            [odisseu.bridge.pro-supervised :as s]
            [odisseu.bridge.host-witness :as w]
            [odisseu.bridge.pro-runtime :as r]
            [pokemon.tests.host-witness-test :as fixture])
  (:import [java.nio.charset StandardCharsets]
           [java.security KeyPairGenerator]
           [java.util Base64]))

(defn encode [b] (.encodeToString (Base64/getEncoder) b))
(defn raw-frame [p sig]
  (.getBytes (pr-str {:payload (encode p) :signature (encode sig)}) StandardCharsets/UTF_8))
(defn ctx []
  (let [pins (assoc fixture/pins :scope "contabo-mtls" :endpoint "127.0.0.1:8998")
        kp (.generateKeyPair (KeyPairGenerator/getInstance "Ed25519"))
        a (#'w/build-authority (.getPublic kp) pins (constantly 1000) (constantly 1000000000))
        payload (fixture/payload pins)
        signature (fixture/sign kp payload)]
    {:pins pins :kp kp :a a :payload payload :signature signature}))
(deftest bounded-frame-and-invalid-signature
  (let [{:keys [a payload signature]} (ctx)
        good (raw-frame payload signature)]
    (is (true? (#'s/ingest-frame! a (constantly good))))
    (is (= :contabo-mtls (:scope (r/observation a))))
    (is (false? (#'s/ingest-frame! a (constantly (.getBytes "{:payload \"x\" :signature \"x\"}")))))
    (is (nil? (r/observation a)))
    (is (false? (#'s/ingest-frame! a (constantly good))))))
(deftest monitor-revokes-on-reader-loss
  (let [{:keys [a payload signature]} (ctx)
        raw (atom (raw-frame payload signature))
        m (#'s/start-monitor! a #(or @raw (throw (ex-info "absent" {}))))]
    (try
      (loop [n 100]
        (when (and (pos? n) (nil? (r/observation a))) (Thread/sleep 10) (recur (dec n))))
      (is (some? (r/observation a)))
      (reset! raw nil)
      (is (= true (deref (:stopped m) 2000 :timeout)))
      (is (nil? (r/observation a)))
      (finally ((:close! m))))))
(deftest rejects-wrong-scope-and-no-signer
  (is (thrown? Exception (#'s/start-supervised! {:config {:scope :contabo} :pins {}})))
  (is (thrown? Exception (#'s/start-supervised! {:config {:scope :contabo-mtls} :pins {:scope "contabo-mtls"}
                                               :public (byte-array 44) :read-frame (constantly nil)}))))


(deftest trusted-signed-initial-frame-starts-only-through-runtime
  (let [pins (assoc fixture/pins :scope "contabo-mtls" :endpoint "127.0.0.1:8998")
        kp (.generateKeyPair (KeyPairGenerator/getInstance "Ed25519"))
        now (System/currentTimeMillis)
        payload (fixture/payload (merge pins {:issued-at-ms (- now 100) :expires-at-ms (+ now 8000)}))
        signature (fixture/sign kp payload)
        raw (atom (raw-frame payload signature))
        c {:scope :contabo-mtls}
        start-called (atom false)]
    (with-redefs [r/start! (fn [config authority]
                             (is (= c config))
                             (is (= :independently-fenced-and-reconciled-mtls-v3
                                    (:kind (r/observation authority))))
                             (reset! start-called true)
                             {:port 12345})]
      (let [started (#'s/start-supervised! {:config c :pins pins :public (.getEncoded (.getPublic kp))
                                            :read-frame #(deref raw)})]
        (try
          (is @start-called)
          (is (= {:port 12345} (:http started)))
          (reset! raw nil)
          (is (= true (deref (get-in started [:monitor :stopped]) 2000 :timeout)))
          (is (nil? (r/observation (:authority started))))
          (finally ((get-in started [:monitor :close!]))))))))


(deftest raid-auto-feature-is-explicit-and-not-authority
  (let [c {:scope :contabo-mtls}]
    (doseq [flag [nil "false"]]
      (is (= c (#'s/raid-auto-config c false flag)))
      (is (= (assoc c :application-bridge true) (#'s/raid-auto-config c true flag))))
    (is (= (assoc c :application-bridge true :raid-auto-tick-enabled? true)
           (#'s/raid-auto-config c true "true")))
    (is (thrown? Exception (#'s/raid-auto-config c false "true")))
    (doseq [flag ["" "TRUE" "1" "yes"]]
      (is (thrown? Exception (#'s/raid-auto-config c true flag))))))
