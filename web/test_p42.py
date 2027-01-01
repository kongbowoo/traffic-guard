import time
import unittest
import defense
import specialty_stats

def rule(attack,method,rate=None):
    r=dict(attack="tcp."+attack,method=method,detector="session_state")
    if rate is not None:r.update(scope="object",rate=rate)
    return r

def obj():
    return dict(id="0123456789abcdef",name="proxy",cidr="192.0.2.2/32",
        service=dict(protocol="tcp",first=443,last=443,priority=100),
        policy=dict(limits=[],acl=[],discard=[],tcp=dict(mode="strict",syn=10,idle=60,close=5,new={},concurrent={}),
                    specialty=[rule("syn_flood","syn_proxy"),rule("slow_connection","client_progress_timeout",10),
                               rule("retransmission_anomaly","retransmit_limit",5),rule("ack_flood","session_check")]))

class AdvancedTCP(unittest.TestCase):
    def test_config_and_stats(self):
        config="\n".join(defense.object_lines(obj(),2))+"\n"
        defense.native_validate(config,2)
        self.assertIn("tcp_proxy obj_0123456789abcdef\n",config)
        self.assertIn("tcp_slow obj_0123456789abcdef 10\n",config)
        self.assertIn("tcp_session_check obj_0123456789abcdef\n",config)
        index=specialty_stats.rule_index(config)
        self.assertEqual(index["a:0:tcp_proxy"]["method"],"syn_proxy")
        self.assertEqual(index["a:0:tcp_slow"]["method"],"client_progress_timeout")
        now=int(time.time())
        _,_,_,rows=specialty_stats.parse(f"TGR1 {now} 2 enforce\na 0 tcp_proxy 4 1 0\n".encode(),now)
        self.assertEqual(rows["a:0:tcp_proxy"],[4,1,0])
    def test_validation(self):
        for change in (
            lambda o:o.update(cidr="192.0.2.0/24"),
            lambda o:o["service"].update(last=444),
            lambda o:o["policy"]["tcp"].update(mode="loose"),
            lambda o:o["policy"]["tcp"].update(syn=3),
            lambda o:o["policy"]["specialty"].append(rule("syn_flood","source_auth")),
            lambda o:o["policy"]["specialty"][1].update(rate=60),
            lambda o:o["policy"].update(tcp=None),
        ):
            o=obj();change(o)
            with self.assertRaises(defense.Invalid):defense.object_lines(o,1)
