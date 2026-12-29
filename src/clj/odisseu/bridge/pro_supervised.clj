(ns odisseu.bridge.pro-supervised
  "Writer-side supervised Pro entrypoint. Root controller owns all pins,
   signing and fencing. This process never grants an authority or resumes
   writes. Loss of witness permanently revokes this instance and stops it.
   No Local fallback, implicit migration, Node/WhatsApp or environment authority switch."
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [odisseu.bridge.host-witness :as witness]
            [odisseu.bridge.pro-runtime :as runtime])
  (:import [java.io PushbackReader StringReader]
           [java.nio.charset StandardCharsets]
           [java.nio.file Files Path Paths LinkOption OpenOption StandardOpenOption]
           [java.nio.file.attribute PosixFilePermission]
           [java.util Base64]
           [java.util.concurrent.atomic AtomicBoolean]))

(def ^:private nofollow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))
(def ^:private forbidden-permissions
  #{PosixFilePermission/GROUP_WRITE PosixFilePermission/OTHERS_WRITE})
(defn- need! [ok] (when-not ok (throw (ex-info "supervised_runtime_refused" {}))))
(defn- path [s] (Paths/get s (make-array String 0)))

(defn- root-file! [^Path p]
  ;; The kernel-enforced root-owned read-only bind is independently checked
  ;; by the host. Refuse symlinks, remapped paths and writable producer files.
  (need! (and (.isAbsolute p) (= p (.toRealPath p nofollow))
              (Files/isRegularFile p nofollow)
              (= 0 (Files/getAttribute p "unix:uid" nofollow))
              (not-any? forbidden-permissions (Files/getPosixFilePermissions p nofollow)))))

(defn- bounded-file [^Path p max-bytes]
  (root-file! p)
  (with-open [in (Files/newInputStream p (into-array OpenOption [StandardOpenOption/READ LinkOption/NOFOLLOW_LINKS]))]
    (let [raw (.readNBytes in (inc max-bytes))]
      (need! (<= 1 (alength raw) max-bytes))
      raw)))

(defn- read-edn-one [raw]
  (with-open [r (PushbackReader. (StringReader. (String. ^bytes raw StandardCharsets/UTF_8)))]
    (let [opts {:eof ::end :readers {} :default (fn [& _] (need! false))}
          v (edn/read opts r)]
      (need! (and (not= ::end v) (= ::end (edn/read opts r))))
      v)))

(defn- decode [s max-bytes]
  (need! (and (string? s) (<= 1 (count s) (* 2 max-bytes))))
  (let [b (.decode (Base64/getDecoder) ^String s)]
    (need! (and (<= 1 (alength b) max-bytes)
                (= s (.encodeToString (Base64/getEncoder) b))))
    b))

(defn- frame [raw]
  (let [m (read-edn-one raw)]
    (need! (and (map? m) (= #{:payload :signature} (set (keys m)))))
    (let [p (decode (:payload m) 4096) s (decode (:signature m) 64)]
      (need! (= 64 (alength s)))
      [p s])))

(defn- ingest-frame! [authority read-frame]
  (try
    (let [[p s] (frame (read-frame))]
      (need! (true? (witness/accept! authority p s)))
      (need! (some? (runtime/observation authority)))
      true)
    (catch Throwable _ (witness/revoke! authority) false)))

(defn- start-monitor! [authority read-frame]
  (let [closed (AtomicBoolean. false)
        stopped (promise)
        t (Thread.
           (fn []
             (try
               (loop []
                 (when-not (.get closed)
                   (when (ingest-frame! authority read-frame)
                     (Thread/sleep 150)
                     (recur))))
               (catch InterruptedException _ nil)
               (finally
                 (witness/revoke! authority)
                 (deliver stopped true))))
           "odisseu-physical-witness-monitor")]
    (.setDaemon t true)
    (.start t)
    {:stopped stopped :close! (fn [] (.set closed true) (.interrupt t)
                                ;; Never leave a live permission after stop.
                                (witness/revoke! authority))}))

(defn- secret [name]
  (let [s (str/trim (String. ^bytes (bounded-file (path (str "/run/secrets/" name)) 128)
                              StandardCharsets/UTF_8))]
    (need! (re-matches #"[0-9a-f]{64}" s))
    s))

(defn- raid-auto-config [cfg app? flag]
  ;; The existing root-owned application marker and physical lease remain
  ;; prerequisites. The Docker environment is sealed by host topology. This
  ;; switch selects a gameplay capability, never physical authority or resume.
  (need! (contains? #{nil "false" "true"} flag))
  (need! (or (not= "true" flag) app?))
  (cond-> cfg
    app? (assoc :application-bridge true)
    (= "true" flag) (assoc :raid-auto-tick-enabled? true)))

(defn- actual-inputs []
  (let [pins (read-edn-one (bounded-file (path "/witness/pins.edn") 8192))
        public (bounded-file (path "/witness/public.der") 128)
        ;; Never derive pins from a requested endpoint. Pins are root-enrolled
        ;; separately and the witness verifies Ed25519 signatures.
        _ (need! (and (= "contabo-mtls" (:scope pins)) (= "127.0.0.1:8998" (:endpoint pins))))
        cfg {:scope :contabo-mtls :endpoint "127.0.0.1:8998"
             :pokemon-db "odisseu-pokemon" :platform-db "odisseu-platform"
             :pokemon-db-id (:pokemon-db-id pins) :platform-db-id (:platform-db-id pins)
             :instance-id (:instance-id pins) :maintenance-dir "/state"
             :access-key (secret "peer_access") :peer-secret (secret "peer_secret")
             :token (secret "bridge_http_token") :maintenance-token (secret "bridge_maintenance_token")}]
    (let [marker (path "/witness/application-bridge.txt")
          app? (Files/exists marker nofollow)
          _ (when app? (need! (= "ODISSEU_APP_BRIDGE_V1\n" (String. ^bytes (bounded-file marker 64) StandardCharsets/UTF_8))))]
      {:pins pins :public public :config (raid-auto-config cfg app? (System/getenv "ODISSEU_BRIDGE_RAID_AUTO_TICK"))
     :read-frame #(bounded-file (path "/witness/frame.edn") 8192)})))

(defn- start-supervised! [{:keys [pins public config read-frame]}]
  (need! (= :contabo-mtls (:scope config)))
  (need! (= "contabo-mtls" (:scope pins)))
  (let [a (witness/authority public pins)]
    (need! (ingest-frame! a read-frame))
    (let [m (start-monitor! a read-frame)]
      (try
        (let [http (runtime/start! config a)]
          (if (runtime/observation a)
            {:http http :authority a :monitor m}
            (do (runtime/quiesce-and-stop! http 1000) (need! false))))
        (catch Throwable e ((:close! m)) (throw e))))))

(defn -main [& args]
  ;; This entrypoint is explicit. It cannot be activated via embedded Local
  ;; bootstrap settings, or enroll a key/pin or generate a signed witness.
  ;; Controller MUST verify physical source fence, target reconciliation and
  ;; continuously produce signed observations before initiating this process.
  (try
    (need! (empty? args))
    ;; Docker must first start the waiting writer holder so the independent
    ;; host observes its exact process/namespace before publishing frame one.
    ;; No database connections or sockets before the signed initial frame.
    (let [deadline (+ (System/nanoTime) 45000000000)]
      (loop []
        (need! (< (System/nanoTime) deadline))
        (when-not (Files/exists (path "/witness/frame.edn") nofollow)
          (Thread/sleep 200) (recur))))
    (let [{:keys [http monitor authority]} (start-supervised! (actual-inputs))]
      (println "SUPERVISED_PRO_FROZEN" (:port http))
      (flush)
      ;; No resume, no app/session activation, just wait for permanent loss.
      @(:stopped monitor)
      (witness/revoke! authority)
      (runtime/quiesce-and-stop! http 10000)
      (println "SUPERVISED_PRO_STOP_REQUESTED_NO_RELEASE")
      (flush)
      (shutdown-agents)
      (System/exit 2))
    (catch Throwable _
      ;; Do not emit raw exception messages/URIs/key material.
      (println "SUPERVISED_PRO_REFUSED_NO_RELEASE")
      (flush)
      (shutdown-agents)
      (System/exit 2))))
