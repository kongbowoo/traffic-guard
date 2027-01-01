import unittest
import attack_catalog
import defense
import specialty_stats

def rule(attack, method, rate=2, scope="object", detector="session_state"):
    return dict(attack=attack, method=method, rate=rate, scope=scope, detector=detector)

def obj(*rules):
    return dict(id="0123456789abcdef", name="web", cidr="192.0.2.1/32",
                policy=dict(limits=[], acl=[], discard=[], specialty=list(rules),
                            tcp=dict(mode="strict", syn=10, idle=120, close=30,new={},concurrent={})))

class TCPMethods(unittest.TestCase):
    def test_stateful_rules_and_stats_index(self):
        o=obj(rule("tcp.syn_flood","tcp_half_open"), rule("tcp.connection_flood","tcp_new"),
              rule("tcp.connection_flood","tcp_concurrent",scope="src"))
        config="\n".join(defense.object_lines(o,1))+"\n"
        self.assertIn("tcp_half_open obj_0123456789abcdef object 2\n",config)
        defense.native_validate(config,1)
        rows=specialty_stats.rule_index(config)
        self.assertEqual(rows["s:0:tcp_half_open:object"]["attack"],"tcp.syn_flood")
        self.assertEqual(rows["s:0:tcp_concurrent:src"]["method"],"tcp_concurrent")
        self.assertEqual(specialty_stats.parse(b"TGR1 100 1 enforce\ns 0 tcp_half_open object 6 3 1",100)[3],
                         {"s:0:tcp_half_open:object":[6,3,1]})
        for bad in (b"s 0 tcp_half_open bad 6 3 1",b"s 0 tcp_half_open object 6 6 1",b"s 32 tcp_half_open object 6 3 1"):
            with self.assertRaises(ValueError):
                specialty_stats.parse(b"TGR1 100 1 enforce\n"+bad,100)
    def test_requires_session_and_no_duplicate_native_quota(self):
        o=obj(rule("tcp.syn_flood","tcp_half_open"))
        o["policy"]["tcp"]=None
        with self.assertRaises(defense.Invalid): defense.object_lines(o,1)
        o=obj(rule("tcp.syn_flood","tcp_half_open"))
        o["policy"]["tcp"]["half_open"]={"object":10}
        with self.assertRaises(defense.Invalid): defense.object_lines(o,1)
        o=obj(rule("tcp.connection_flood","tcp_concurrent"),rule("tcp.slow_connection","tcp_concurrent"))
        with self.assertRaises(defense.Invalid): defense.object_lines(o,1)
    def test_flags_and_legacy(self):
        o=obj(*(rule("tcp."+a,m,detector="fixed_threshold") for a,m in
                [("rst_flood","pps"),("fin_flood","pps"),("psh_ack_flood","pps"),("ack_flood","ack_only_rate")]))
        config="\n".join(defense.object_lines(o,1))+"\n"
        for sel in ("tcp_rst","tcp_fin","tcp_psh_ack","tcp_ack_only"):
            self.assertIn(" "+sel+" object pps 2",config)
        self.assertEqual(attack_catalog.CAPABILITIES[("tcp.ack_flood","pps")]["selector"],"ack")
        defense.native_validate(config,1)
