import json
import tempfile
import time
from pathlib import Path
import storage
import specialty_stats
import releases
import unittest
import attack_catalog
import defense

def policy(*rules):
    return {"limits": [], "acl": [], "discard": [], "tcp": None, "specialty": list(rules)}

def syn(scope="object", rate=100):
    return {"attack": "tcp.syn_flood", "method": "syn_rate", "detector": "fixed_threshold", "scope":scope, "rate":rate}

class Specialty(unittest.TestCase):
    def test_specialty_compiles_to_native_rule(self):
        obj=dict(id="0123456789abcdef",name="web",cidr="192.0.2.1/32",policy=policy(syn()))
        config="\n".join(defense.object_lines(obj,1))+"\n"
        self.assertIn("limit obj_0123456789abcdef syn object pps 100\n",config)
        self.assertIn("#@specialty tcp.syn_flood syn_rate fixed_threshold",config)
        defense.native_validate(config,1)
        self.assertEqual(obj["policy"]["limits"],[])

    def test_reject_planned_or_invalid_and_conflicts(self):
        for bad in [dict(syn(),method="syn_cookie"),dict(syn(),detector="dynamic_baseline"),
                    dict(syn(),rate=True),dict(syn(),scope="bogus"),dict(syn(),attack="does.not.exist"),
                    dict(syn(),rate=0),dict(syn(),extra=1)]:
            with self.subTest(bad=bad), self.assertRaises(defense.Invalid):
                defense.validate_policy(policy(bad))
        with self.assertRaises(defense.Invalid):
            defense.validate_policy(policy(syn(),syn()))
        p=policy(syn());p["limits"]=[dict(selector="syn",scope="object",unit="pps",rate=1)]
        with self.assertRaises(defense.Invalid):
            defense.validate_policy(p)

    def test_catalog_capabilities_are_explicit(self):
        items={x["id"]:x for x in attack_catalog.catalog()}
        self.assertGreaterEqual(len(items),63)
        methods={x["id"]:x for x in items["tcp.syn_flood"]["methods"]}
        self.assertEqual(methods["syn_rate"]["status"],"available")
        self.assertEqual(methods["syn_cookie"]["status"],"available")
        self.assertEqual(methods["syn_rate"]["detector"],"fixed_threshold")
        self.assertEqual(methods["syn_rate"]["unit"],"pps")
        self.assertEqual(items["http2.rapid_reset"]["status"],"planned")
        self.assertIn("detectors",items["tcp.syn_flood"])

    def test_defense_catalog_scope_network_layer_and_above(self):
        items={x["id"]:x for x in attack_catalog.catalog()}
        self.assertNotIn("arp.flood", attack_catalog.ATTACKS)
        self.assertNotIn("arp", {attack.split(".", 1)[0] for attack in items})
        for attack in ("ipv6.flood", "ipv6.extension_anomaly", "icmp.flood",
                       "udp.flood", "tcp.syn_flood", "dns.query_flood",
                       "quic.session_flood", "agent.mcp_loop"):
            with self.subTest(attack=attack): self.assertIn(attack, items)
        with self.assertRaises(defense.Invalid):
            defense.validate_policy(policy(dict(attack="arp.flood", method="pps",
                                                detector="fixed_threshold", scope="object", rate=10)))

    def test_discard_and_service_restriction(self):
        r=dict(attack="dns.malformed",method="malformed_drop",detector="protocol_validation")
        obj=dict(id="0123456789abcdef",name="dns",cidr="192.0.2.1/32",policy=policy(r))
        config="\n".join(defense.object_lines(obj,1))+"\n"
        self.assertIn("discard obj_0123456789abcdef dns_malformed\n",config)
        defense.native_validate(config,1)
        obj["service"]=dict(protocol="tcp",first=53,last=53,priority=100)
        with self.assertRaises(defense.Invalid):
            defense.object_lines(obj,1)


    def test_revision_bound_observations(self):
        now=int(time.time())
        obj=dict(id="0123456789abcdef",name="web",cidr="192.0.2.1/32",policy=policy(syn()))
        config="\n".join(defense.object_lines(obj,1))+"\n"
        t,rev,mode,rows=specialty_stats.parse(f"TGR1 {now} 1 monitor\nr 0 12 3 1\n".encode(),now)
        for invalid in (f"TGR1 {now} 1 monitor\nr 0 1 2 0",f"TGR1 {now} 1 monitor\nr 0 1 0 0\nr 0 1 0 0"):
            with self.assertRaises(ValueError):specialty_stats.parse(invalid.encode(),now)
        with tempfile.TemporaryDirectory() as temp:
            home=Path(temp)
            with storage.connect(home) as c:
                storage.initialize(c)
                c.execute("INSERT INTO defense_releases VALUES(1,1,1,?,?,?, ?,NULL)",(config,now,"admin","test"))
                c.execute("INSERT INTO rule_windows VALUES(?,?,?,?)",(t,rev,mode,json.dumps(rows)))
                c.execute("INSERT INTO rule_windows VALUES(?,?,?,?)",(t,2,mode,json.dumps(rows)))
                (home/(releases.FILE+".status")).write_text(f"TG-DEFENSE-STATUS 1 {now} 1 1 1 applied")
                report=specialty_stats.report(c,{"object":"obj_"+obj["id"]},home,now)
                self.assertEqual(report["modes"]["monitor"]["attacks"]["tcp.syn_flood"],[12,3,1])
                self.assertEqual(report["modes"]["enforce"]["methods"]["syn_rate"],[None,None,None])
                self.assertEqual(report["modes"]["monitor"]["samples"],1)
                self.assertEqual(report["revision"],1)

    def test_p5_protocol_rules_compile_and_preserve_directional_boundary(self):
        rules=(
            dict(attack="ip.fragment_anomaly",method="malformed_drop",detector="protocol_validation"),
            dict(attack="icmp.echo_request_flood",method="pps",detector="fixed_threshold",scope="object",rate=10),
            dict(attack="udp.ntp_reflection",method="pps",detector="fixed_threshold",scope="src",rate=20),
        )
        obj=dict(id="0123456789abcdef",name="p5",cidr="192.0.2.1/32",policy=policy(*rules))
        conf="\n".join(defense.object_lines(obj,1))+"\n"
        self.assertIn("discard obj_0123456789abcdef ip_frag_invalid\n",conf)
        self.assertIn("limit obj_0123456789abcdef icmp_echo_request object pps 10\n",conf)
        self.assertIn("limit obj_0123456789abcdef udp_ntp_src src pps 20\n",conf)
        defense.native_validate(conf,1)
        index=specialty_stats.rule_index(conf)
        self.assertEqual(index["d:0:ip_frag_invalid"]["attack"],"ip.fragment_anomaly")
        now=int(time.time())
        _,_,_,rows=specialty_stats.parse(f"TGR1 {now} 1 monitor\nd 0 ip_frag_invalid 2\n".encode(),now)
        self.assertEqual(rows["d:0:ip_frag_invalid"],[2,2,0])
        obj["service"]=dict(protocol="udp",first=53,last=53,priority=100)
        with self.assertRaises(defense.Invalid):
            defense.object_lines(obj,1)
        # No association or reassembly is implied by matching a source port.
        items={x["id"]:x for x in attack_catalog.catalog()}
        methods={x["id"]:x["status"] for x in items["udp.ntp_reflection"]["methods"]}
        self.assertEqual(methods["response_correlation"],"planned")
        self.assertEqual(items["ip.teardrop"]["status"],"planned")

    def test_p52_udp_correlation_explicit_selector(self):
        r=dict(attack="udp.reflection",method="response_correlation",detector="response_correlation",scope="object",rate=20)
        obj=dict(id="0123456789abcdef",name="p52",cidr="192.0.2.1/32",policy=policy(r))
        config="\n".join(defense.object_lines(obj,1))+"\n"
        self.assertIn("limit obj_0123456789abcdef udp_unmatched_response object pps 20\n",config)
        defense.native_validate(config,1)
        self.assertEqual(specialty_stats.rule_index(config)["r:0"]["detector"],"response_correlation")
        obj["service"]=dict(protocol="tcp",first=443,last=443,priority=100)
        with self.assertRaises(defense.Invalid):defense.object_lines(obj,1)
        obj["policy"]=policy(dict(r,attack="udp.ssdp_reflection"))
        with self.assertRaises(defense.Invalid):defense.validate_policy(obj["policy"])

    def test_p5_full_bounded_telemetry_window(self):
        now=int(time.time())
        discards=("tcp_malformed","udp_malformed","icmp_malformed","dns_short","dns_malformed",
                  "ip_frag","tcp_frag","udp_frag","tcp_syn_payload","tcp_urgent_pointer","ip_frag_invalid")
        lines=[f"TGR1 {now} 1 monitor"]
        lines += [f"r {i} 1 0 0" for i in range(128)]
        for i in range(32):
            lines += [f"d {i} {s} 1" for s in discards]
            lines += [f"s {i} {c} {s} 1 0 0" for c in ("tcp_new","tcp_concurrent","tcp_half_open")
                      for s in ("object","dst","src")]
            lines += [f"a {i} {c} 1 0 0" for c in
                      ("tcp_proxy","tcp_session_check","tcp_slow","tcp_retransmit")]
        _,_,_,rows=specialty_stats.parse("\n".join(lines).encode(),now)
        self.assertEqual(len(rows),896)
        self.assertEqual(rows["d:31:ip_frag_invalid"],[1,1,0])
        with self.assertRaises(ValueError):
            specialty_stats.parse(("\n".join(lines)+"\nr 0 1 0 0").encode(),now)

    def test_p5_rejects_unreachable_native_and_basic_rules(self):
        for transport, directive, selector in (
            ("udp","discard x ip_frag_invalid","ip_frag_invalid"),
            ("udp","limit x icmp_echo_request object pps 10","icmp_echo_request"),
            ("tcp","limit x udp_ntp_src object pps 10","udp_ntp_src"),
        ):
            with self.subTest(selector=selector):
                with self.assertRaises(defense.Invalid):
                    defense.native_validate(f"object x 192.0.2.1/32 {transport} 53 53 100\n{directive}\n",1)
                basic=policy()
                if directive.startswith("discard"):basic["discard"]=[selector]
                else:basic["limits"]=[dict(selector=selector,scope="object",unit="pps",rate=10)]
                obj=dict(id="0123456789abcdef",name="p5",cidr="192.0.2.1/32",policy=basic,
                         service=dict(protocol=transport,first=53,last=53,priority=100))
                with self.assertRaises(defense.Invalid):
                    defense.object_lines(obj,1)
