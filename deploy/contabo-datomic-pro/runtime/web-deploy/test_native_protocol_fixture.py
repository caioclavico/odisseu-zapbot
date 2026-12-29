"""Optional real Clojure no-DB fixture; never executes a production URI."""
import os,pathlib,tempfile,subprocess,unittest
from admitted_host_v2 import NATIVE_PROTOCOL_PREFIX,native_attempt_result,SCANNER
from native_checkpoint_v2 import source_observation
from plan_contract import Refused

CLASSPATH=os.getenv('ODISSEU_TEST_CLOJURE_CLASSPATH')
NONCE='a'*64
SECRET=b'SYNTHETIC_PRIVATE_LOG_NOT_PROTOCOL'
STUB=b"""(ns datomic.api)
(println (apply str (repeat 900 "SYNTHETIC_PRIVATE_LOG_NOT_PROTOCOL")))
(.println System/out "JAVA_LOG_BEFORE_OBSERVER")
(defn entid [& _] (throw (Exception. "NO_DB_ALLOWED")))
(defn datoms [& _] (throw (Exception. "NO_DB_ALLOWED")))
(defn basis-t [& _] (throw (Exception. "NO_DB_ALLOWED")))
(defn history [& _] (throw (Exception. "NO_DB_ALLOWED")))
(defn connect [& _] (throw (Exception. "NO_DB_ALLOWED")))
(defn db [& _] (throw (Exception. "NO_DB_ALLOWED")))
(defn release [& _] (throw (Exception. "NO_DB_ALLOWED")))
"""
LOGS=b'(println "CLOJURE_LOG_AFTER_LOAD") (.println System/out "JAVA_LOG_AFTER_LOAD") (.println System/err "JAVA_DIRECT_ERR") '
SUCCESS=b"""(alter-var-root #'observe-source
 (fn [_] (fn [] """+LOGS+b"""
 (mapv (fn [[role id]] {:role role :id id :id-sha256 (k/db-id-sha id) :basis 10
   :schema {:count 1 :sha256 (k/digest-text "schema")}
   :current {:count 2 :sha256 (k/digest-text "current")}
   :history {:count 3 :sha256 (k/digest-text "history")}})
  [["pokemon" "fixture-pokemon"] ["platform" "fixture-platform"]]))))
"""
FAILURE=b"""(alter-var-root #'observe-source
 (fn [_] (fn [] """+LOGS+b"""
 (stage! "history") (throw (ex-info "unsupported_native_value" {:private "SYNTHETIC_PRIVATE_LOG_NOT_PROTOCOL"})))))
"""
@unittest.skipUnless(CLASSPATH,'explicit local Clojure classpath required; no DB')
class NativeProtocolFixture(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.d=pathlib.Path(self.t.name)
  path=self.d/'datomic';path.mkdir();(path/'api.clj').write_bytes(STUB)
  p=pathlib.Path(__file__).resolve().parent
  kernel,observer,source=[(p/n).read_bytes() for n in SCANNER]
  entry=b'(try\n  (let [[nonce] *command-line-args*]'
  self.assertEqual(source.count(entry),1);before,after=source.split(entry)
  self.prefix=NATIVE_PROTOCOL_PREFIX+kernel+b"\n(in-ns 'user)\n"+observer+b'\n'+before
  self.suffix=entry+after
 def run_fixture(self,entry):
  # Actual launch semantics with fake datomic.api shadowing any real library;
  # every DB method raises. The source entry point itself is unmodified.
  cp=str(self.d)+os.pathsep+CLASSPATH
  return subprocess.run(['java','-Xms128m','-Xmx768m','-cp',cp,'clojure.main','-',NONCE],
     input=self.prefix+b'\n'+entry+b'\n'+self.suffix,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,cwd=self.d)
 def test_success_exact_four_protocol_lines_despite_noisy_libraries(self):
  r=self.run_fixture(SUCCESS)
  self.assertEqual(r.returncode,0);self.assertEqual(len(r.stdout.splitlines()),4)
  self.assertLess(len(r.stdout),8192);self.assertGreater(len(r.stderr),21865)
  self.assertNotIn(SECRET,r.stdout);self.assertIn(SECRET,r.stderr)
  self.assertIn(b'JAVA_LOG_BEFORE_OBSERVER',r.stderr);self.assertIn(b'CLOJURE_LOG_AFTER_LOAD',r.stderr)
  self.assertIn(b'JAVA_DIRECT_ERR',r.stderr)
  cp,_=source_observation(r.stdout,NONCE,{'pokemon':'fixture-pokemon','platform':'fixture-platform'},minimum_basis={'pokemon':9,'platform':9})
  self.assertEqual(cp['basis'],{'pokemon':10,'platform':10})
  for polluted in (b'log\n'+r.stdout,r.stdout+b'log\n',r.stdout+r.stdout,b'x'*8193):
   with self.assertRaises(Refused):
    source_observation(polluted,NONCE,{'pokemon':'fixture-pokemon','platform':'fixture-platform'},minimum_basis={'pokemon':9,'platform':9})

 def test_failure_exact_marker_despite_noise(self):
  r=self.run_fixture(FAILURE)
  self.assertEqual(r.returncode,2)
  self.assertEqual(r.stdout,b'NATIVE_SOURCE_CHECKPOINT_REFUSED_NO_RELEASE history unsupported-native-value\n')
  self.assertGreater(len(r.stderr),21865);self.assertNotIn(SECRET,r.stdout)
  result=native_attempt_result(r.returncode,r.stdout,r.stderr,True)
  self.assertEqual((result['stage'],result['classification']),('history','unsupported-native-value'))
  self.assertNotIn(SECRET,str(result).encode())
if __name__=='__main__':unittest.main()
