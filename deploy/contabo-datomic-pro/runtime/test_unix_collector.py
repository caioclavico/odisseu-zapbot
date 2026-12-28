import io,json,stat,time,unittest
from types import SimpleNamespace
from unittest.mock import patch,Mock
import physical_topology as t

class UnixCollectorTests(unittest.TestCase):
    def test_exact_get_and_identity(self):
        cid='a'*64
        conn=Mock(); response=Mock(status=200)
        response.read.return_value=json.dumps({'Id':cid,'State':{'Running':False}}).encode()
        conn.getresponse.return_value=response
        with patch.object(t,'_LocalDockerInspect',return_value=conn):
            self.assertEqual(t._inspect_one_container(cid,time.monotonic()+2)[0]['Id'],cid)
        conn.request.assert_called_once_with('GET','/containers/'+cid+'/json',headers={'Connection':'close'})
        conn.close.assert_called_once()
    def test_bad_response_fails_closed(self):
        cid='a'*64
        for status,raw in [(404,b'{}'),(200,b'{}'),(200,b'{"Id":"wrong"}'),(200,b'{"Id":"x","Id":"y"}'),(200,b'x'*(1024*1024+1))]:
            conn=Mock(); conn.getresponse.return_value=Mock(status=status,read=Mock(return_value=raw))
            with patch.object(t,'_LocalDockerInspect',return_value=conn):
                with self.assertRaises((t.TopologyRefused,KeyError,ValueError)):
                    t._inspect_one_container(cid,time.monotonic()+2)
            conn.close.assert_called_once()
    def test_complete_exact_inventory_and_refusals(self):
        ids=['a'*64,'b'*64,'c'*64]
        mode=stat.S_IFSOCK|0o660
        with patch.object(t.os,'geteuid',return_value=0),patch.object(t.os,'stat',return_value=SimpleNamespace(st_uid=0,st_mode=mode)),patch.object(t,'_inspect_one_container',side_effect=lambda cid,deadline:({'Id':cid},100)):
            self.assertEqual([x['Id'] for x in t._inspect_containers_local(ids)],ids)
            for invalid in ([],[ids[0],ids[0]],['../other']):
                with self.assertRaises(t.TopologyRefused):t._inspect_containers_local(invalid)
            with patch.object(t,'INSPECT_MAX',200):
                with self.assertRaises(t.TopologyRefused):t._inspect_containers_local(ids)
    def test_invalid_id_deadline_before_connection(self):
        with patch.object(t,'_LocalDockerInspect') as conn:
            for cid,d in [('b'*64,time.monotonic()-1),('../',time.monotonic()+2)]:
                with self.assertRaises(t.TopologyRefused):t._inspect_one_container(cid,d)
            conn.assert_not_called()
