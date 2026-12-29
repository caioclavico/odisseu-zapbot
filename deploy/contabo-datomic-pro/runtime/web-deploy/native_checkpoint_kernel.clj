(ns odisseu.native-checkpoint-kernel
  "Stable typed native datom commitments. No connection, file, or network I/O."
  (:import [java.nio ByteBuffer]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.util Base64 Date UUID]
           [java.net URI]))
(defn need [x] (when-not x (throw (ex-info "native_checkpoint_refused" {}))))
(defn bytes-of [s] (.getBytes ^String s StandardCharsets/UTF_8))
(defn hex [^bytes b] (.formatHex (java.util.HexFormat/of) b))
(defn digest-text [s] (hex (.digest (MessageDigest/getInstance "SHA-256") (bytes-of s))))
(def byte-array-class (class (byte-array 0)))
(defn value-form [v]
  ;; Tag the native type explicitly; never stringify Java object identities.
  (cond
    (string? v) ["string" v]
    (keyword? v) ["keyword" (or (namespace v) "") (name v)]
    (instance? Boolean v) ["boolean" v]
    (instance? Long v) ["long" (str v)]
    (instance? Integer v) ["int" (str v)]
    (instance? java.math.BigInteger v) ["biginteger" (str v)]
    (instance? clojure.lang.BigInt v) ["bigint" (str v)]
    (instance? java.math.BigDecimal v) ["bigdec" (.toPlainString ^java.math.BigDecimal v) (.scale ^java.math.BigDecimal v)]
    (instance? Float v) ["float" (str (Float/floatToRawIntBits v))]
    (instance? Double v) ["double" (str (Double/doubleToRawLongBits v))]
    (instance? Date v) ["instant" (str (.getTime ^Date v))]
    (instance? UUID v) ["uuid" (str v)]
    (instance? URI v) ["uri" (str v)]
    (instance? byte-array-class v) ["bytes" (.encodeToString (Base64/getEncoder) v)]
    (vector? v) (do (need (<= (count v) 8)) ["tuple" (mapv value-form v)])
    :else (throw (ex-info "unsupported_native_value" {}))))
(defn bounded-id? [x] (and (integer? x) (<= 0 x Long/MAX_VALUE)))
(defn datom-form [row]
  (let [e (nth row 0) a (nth row 1) v (nth row 2) t (nth row 3) added (nth row 4)]
    (need (and (bounded-id? e) (bounded-id? a) (bounded-id? t) (instance? Boolean added)))
    [(str e) (str a) (value-form v) (str t) added]))
(defn observe-rows
  "Digest every row, preserving native order and multiplicity. Constant
   additional memory apart from one bounded scalar/tuple. Throws on limits."
  [scope rows]
  (need (contains? #{"schema" "current" "history"} scope))
  (let [d (MessageDigest/getInstance "SHA-256")]
    (.update d (bytes-of (str "odisseu-native-index-v1\n" scope "\n")))
    (loop [remaining (seq rows) n 0]
      (if remaining
        (let [b (bytes-of (pr-str (datom-form (first remaining)))) size (alength b)]
          (need (and (< n 10000000) (<= 1 size (* 16 1024 1024))))
          (.update d (.array (.putLong (ByteBuffer/allocate 8) (long size))))
          (.update d b)
          (recur (next remaining) (inc n)))
        (do (need (pos? n)) {:count n :sha256 (hex (.digest d))})))))
(defn db-id-sha [id]
  (need (and (string? id) (re-matches #"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}" id)))
  (digest-text (str "odisseu-native-db-id-v1\n" id)))
