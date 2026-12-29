import copy
import contextlib
import io
import socket
import threading
import time
from unittest.mock import patch
from pathlib import Path
import tempfile
import tomllib
import types
import unittest
from tunnel import easytier_configs, configs, fixture, quantile, reference_check, SCHEMA, CHUNK, duration_block, duration_serve, duration_receive, verify_duration_result, verify_matched_buffers


class BenchmarkProfileTests(unittest.TestCase):
    def test_wire_packet_validation_accounts_for_ethernet_header(self):
        from tunnel import verify_wire_packets
        verify_wire_packets({"packets":10000,"bytes":1514*10000,"drops":1000},11002)
        with self.assertRaises(RuntimeError):
            verify_wire_packets({"packets":10000,"bytes":1515*10000,"drops":1000},11002)
        with self.assertRaises(RuntimeError):
            verify_wire_packets({"packets":10000,"bytes":1514*10000,"drops":1000},22000)

    def test_buffers_log_requires_actual_consistent_capacities(self):
        from tunnel import qtcp_buffer_log
        line='QTCP_BUFFERS {"tx_bytes": 128, "rx_bytes": 256}'
        self.assertEqual(qtcp_buffer_log(line+"\n"+line),{"tx_bytes":128,"rx_bytes":256})
        with self.assertRaises(RuntimeError):qtcp_buffer_log("missing")
        with self.assertRaises(RuntimeError):qtcp_buffer_log(line+"\n"+line.replace("256","512"))

    def test_production_profile_inherits_real_tunnel_defaults(self):
        with tempfile.TemporaryDirectory() as path:
            work = Path(path)
            for side in ("server", "client"):
                (work / side).mkdir()
            args = types.SimpleNamespace(rate="1000", protocol="h2", native_gso=False)
            configs(work, args, "a"*64, "server-fp", "client-fp")
            server, client = [tomllib.loads((work / side / "qtcp.toml").read_text()) for side in ("server","client")]
            for cfg in (server,client):
                self.assertEqual(cfg["defaults"],{"fec_key":"a"*64,"rate_mbps":1000})
            self.assertEqual(server["listen"],{"protocol":"h2","port":41000,"interface":"eth0"})
            self.assertEqual(client["peers"]["benchmark"]["tls"],{"server_fingerprint":"server-fp"})
            self.assertEqual(server["clients"]["benchmark"]["fingerprint"],"client-fp")
            args.rate="auto"
            configs(work,args,"a"*64,"server-fp","client-fp")
            self.assertEqual(tomllib.loads((work/"server"/"qtcp.toml").read_text())["defaults"],{"fec_key":"a"*64})
            args.native_gso=True
            configs(work,args,"a"*64,"server-fp","client-fp")
            cfg=tomllib.loads((work/"server"/"qtcp.toml").read_text())
            self.assertIn("peer",cfg["listen"])

    def test_transparent_profile_changes_only_ingress(self):
        with tempfile.TemporaryDirectory() as path:
            work=Path(path)
            for side in ("server","client"):(work/side).mkdir()
            args=types.SimpleNamespace(rate="auto",protocol="h2",native_gso=False,transparent=True)
            configs(work,args,"a"*64,"server-fp","client-fp")
            server,client=[tomllib.loads((work/side/"qtcp.toml").read_text()) for side in ("server","client")]
            self.assertEqual(server["defaults"],client["defaults"])
            self.assertEqual(server["defaults"],{"fec_key":"a"*64})
            self.assertTrue(server["listen"]["transparent"])
            self.assertEqual(server["clients"]["benchmark"]["ports"],[18080])
            self.assertEqual(client["peers"]["benchmark"]["virtual_ip"],"10.250.0.2")
            self.assertNotIn("services",server)
            self.assertNotIn("forwards",client)

    def test_easytier_comparison_switches_only_outer_transport(self):
        with tempfile.TemporaryDirectory() as path:
            work=Path(path)
            for side in ("server","client"):
                (work/side).mkdir()
            qtcp=types.SimpleNamespace(backend="et-qtcp")
            easytier_configs(work,qtcp)
            q=[tomllib.loads((work/side/"et.toml").read_text()) for side in ("server","client")]
            self.assertEqual(q[0]["listeners"],["qtcp://192.0.2.2:41000"])
            self.assertEqual(q[1]["listeners"],[])
            self.assertEqual(q[1]["peer"],[{"uri":"qtcp://192.0.2.2:41000"}])
            self.assertEqual(q[0]["network_identity"],q[1]["network_identity"])
            self.assertFalse((work/"server"/"links.toml").exists())
            easytier_configs(work,types.SimpleNamespace(backend="et-bbr"))
            k=[tomllib.loads((work/side/"et.toml").read_text()) for side in ("server","client")]
            self.assertEqual(k[0]["listeners"],["tcp://192.0.2.2:41000"])
            self.assertEqual(k[1]["peer"],[{"uri":"tcp://192.0.2.2:41000"}])
            for a,b in zip(q,k):
                for key in ("ipv4","flags","secure_mode"):
                    self.assertEqual(a[key],b[key])

    def test_reference_rejects_mismatched_profiles_or_environment(self):
        old={"schema":SCHEMA,"settings":{"profile":"production-defaults"},"environment":{"kernel":"test"},
             "complete":True,"runs":[{"case":"harsh","seed":9271,"body":{"mbps":100},"netdev_offloads":{"sender":{"gso":"on"}}}]}
        new=copy.deepcopy(old)
        new["runs"][0]["body"]["mbps"]=89
        self.assertFalse(reference_check(new,old,10)[0]["pass"])
        new["runs"][0]["body"]["mbps"]=91
        self.assertTrue(reference_check(new,old,10)[0]["pass"])
        new["settings"]["profile"]="experimental-native-gso"
        with self.assertRaises(ValueError): reference_check(new,old,10)
        new=copy.deepcopy(old)
        new["environment"]["kernel"]="other"
        with self.assertRaises(ValueError): reference_check(new,old,10)
        new=copy.deepcopy(old)
        new["runs"][0]["netdev_offloads"]["sender"]["gso"]="off"
        with self.assertRaises(ValueError): reference_check(new,old,10)
        new=copy.deepcopy(old)
        new["runs"][0]["seed"]=9272
        with self.assertRaises(ValueError): reference_check(new,old,10)

    def test_fixture_quantiles(self):
        blocks=fixture()
        self.assertEqual(len(set(blocks)),64)
        self.assertTrue(all(len(block)==65536-8 for block in blocks))
        self.assertEqual(quantile([1,2,3,4],.999),4)


class PairTests(unittest.TestCase):
    def test_combined_trials_require_unique_complete_same_source(self):
        from compare_layers import combine_trials
        import json
        base=Path(__file__).resolve().parents[2]/"docs"/"benchmarks"/"fec-send-cohort"/"fixed.json"
        data=json.loads(base.read_text())
        pieces=[]
        for r in data["runs"]:
            part=copy.deepcopy(data)
            part["settings"].update(cases=[r["case"]],seeds=[r["seed"]])
            part["runs"]=[r]
            pieces.append(part)
        merged=combine_trials(pieces)
        self.assertEqual(merged["summary"],data["summary"])
        with self.assertRaises(ValueError): combine_trials(pieces[:-1])
        with self.assertRaises(ValueError): combine_trials(pieces+[pieces[0]])
        pieces[0]["binary_sha256"]="different"
        with self.assertRaises(ValueError): combine_trials(pieces)

    def test_layered_comparison_rejects_mismatched_capacity_and_environment(self):
        import json
        import xml.etree.ElementTree as ET
        from compare_layers import compare_layers, chart
        base=Path(__file__).resolve().parents[2]/"docs"/"benchmarks"
        k=json.loads((base/"2026-12-26-linux-bbr-auto.json").read_text())
        q=json.loads((base/"fec-send-cohort"/"fixed.json").read_text())
        # Test fixtures only: align metadata without using these historical
        # measurements as published layer comparison numbers.
        k["settings"]["native_gso_policy"]="kernel"
        k["benchmark_harness_sha256"]="test"
        q["source_commit"]=k["source_commit"]
        q["benchmark_harness_sha256"]="test"
        q["environment"]=k["environment"]
        q["settings"].update(rate_mbps="auto",bottleneck_mbps=1000)
        tcp=copy.deepcopy(q)
        tcp["settings"].update(backend="tunnel",protocol="tcp",tls="TLS 1.3 mutually pinned raw public key")
        for r in tcp["runs"]:r["comparison_memory_pressure"]=False
        h2=copy.deepcopy(tcp);h2["settings"]["protocol"]="h2"
        rows=compare_layers([k,q,tcp,h2])
        k["source_commit"]="unchanged-kernel-reference"
        self.assertEqual(compare_layers([k,q,tcp,h2]),rows)
        self.assertEqual(len(rows),3)
        self.assertTrue(all(len(row["mbps"])==4 for row in rows))
        ET.fromstring(chart(rows,k["settings"]))
        h2["runs"][0]["qtcp_buffers"]["tx"]["tx_bytes"]+=1
        with self.assertRaises(RuntimeError):compare_layers([k,q,tcp,h2])
        h2=copy.deepcopy(tcp);h2["settings"]["protocol"]="h2";h2["environment"]["logical_cpus"]=4
        with self.assertRaises(ValueError):compare_layers([k,q,tcp,h2])

    def test_reference_provenance_reuses_unchanged_runner_across_qtcp_versions(self):
        from compare import compatible_reference_provenance
        old={"source_commit":"old","binary_sha256":"old-bin"}
        new={"source_commit":"new","binary_sha256":"new-bin"}
        self.assertFalse(compatible_reference_provenance(old,new))
        self.assertTrue(compatible_reference_provenance(old,old))
        old["benchmark_harness_sha256"]=new["benchmark_harness_sha256"]="same-script"
        self.assertTrue(compatible_reference_provenance(old,new))
        new["benchmark_harness_sha256"]="changed-script"
        self.assertFalse(compatible_reference_provenance(old,new))

    def test_audited_historical_reference_bound_to_exact_record(self):
        import json
        from compare import compatible_reference_provenance, paired
        base=Path(__file__).resolve().parents[2]/"docs"/"benchmarks"
        new=json.loads((base/"fec-send-cohort"/"fixed.json").read_text())
        old=json.loads((base/"2026-12-26-tcp-brutal-fixed.json").read_text())
        self.assertTrue(compatible_reference_provenance(new,old))
        self.assertEqual(len(paired(new,old)),3)
        changed=copy.deepcopy(old)
        changed["runs"][0]["body"]["mbps"]+=1
        self.assertFalse(compatible_reference_provenance(new,changed))
        changed=copy.deepcopy(new)
        changed["benchmark_harness_sha256"]="unknown"
        self.assertFalse(compatible_reference_provenance(changed,old))

    def test_pair_easytier_only_identical_overlay_and_real_outer_bbr(self):
        import json
        from compare import paired
        base=Path(__file__).resolve().parents[2]/"docs"/"benchmarks"/"fec-send-cohort"
        q=json.loads((base/"fixed.json").read_text())
        q["settings"].update(backend="et-qtcp", rate_mbps="auto", profile="easytier-auto",
                             protocol="EasyTier virtual IPv4 TCP",tls="EasyTier secure mode and encryption",
                             easytier_upstream="pinned",inner_tcp_cc="cubic",diagnostics="QTCP_TX_STATS=1")
        q["benchmark_harness_sha256"]="same-test"
        for r in q["runs"]:
            r.update(et_virtual_links=[{"mtu":1352,"txqlen":500,"qdisc":"fq_codel"}]*2,
                     et_virtual_mtu=[1352,1352], et_tun_stats={"1":{},"2":{}},
                     comparison_memory_pressure=False)
        k=copy.deepcopy(q)
        k["settings"]["backend"]="et-bbr"
        check=q["settings"]["matched_buffers"]
        state=f"ESTAB 0 0 skmem:(r0,rb{2*check['rx_bytes']},t0,tb{2*check['tx_bytes']}) bbr wscale:14,14"
        for r in k["runs"]:
            r.update(et_tcp_initial=[state,state],et_tcp_final=[state,state],et_tcp_cc="bbr")
        self.assertEqual(len(paired(q,k)),3)
        q["settings"]["easytier_patch_sha256"]="a"*64
        with self.assertRaises(ValueError):paired(q,k)
        k["settings"]["easytier_patch_sha256"]="b"*64
        with self.assertRaises(ValueError):paired(q,k)
        k["settings"]["easytier_patch_sha256"]="a"*64
        self.assertEqual(len(paired(q,k)),3)
        k["runs"][0]["et_virtual_links"][0]["txqlen"]=4096
        with self.assertRaises(ValueError):paired(q,k)
        k=copy.deepcopy(q)
        k["settings"]["backend"]="et-cubic-smoke"
        with self.assertRaises(ValueError):paired(q,k)

    def test_bbr_inner_profile_requires_observed_cc_and_audited_runner(self):
        import json
        from compare import paired, compatible_reference_provenance
        base=Path(__file__).resolve().parents[2]/"docs"/"benchmarks"/"easytier-patch-long"
        q=json.loads((base/"qtcp.json").read_text())
        k=json.loads((base/"bbr.json").read_text())
        for d in (q,k):
            d["settings"].update(inner_tcp_cc="bbr",diagnostic_inner_flows=1,diagnostic_outer_mode="auto")
            for r in d["runs"]:
                wire=r["forward_impairment"]
                # Exercise the validator with synthetic valid wire and CC
                # evidence without altering any historical fixture file.
                wire.update(bytes=1400*wire["packets"])
                r["netdev_stats"]["router2_ingress"]["rx"]["packets"]=wire["packets"]+wire["drops"]
                r["et_inner_tcp_cc"]={"tx":"bbr","rx":"bbr"}
        q["benchmark_harness_sha256"]="42aa3ea9b28ef30b442f27e17ab8bbe11d9e28eb90a938415c8aca80be39a91b"
        k["benchmark_harness_sha256"]="0826ddb2907563fee775a273443d68f8365d087cc7b9007a47eb9dbf3a8416fb"
        self.assertTrue(compatible_reference_provenance(q,k))
        self.assertEqual(len(paired(q,k)),3)
        wrong=copy.deepcopy(k);wrong["runs"][0]["et_inner_tcp_cc"]["tx"]="cubic"
        with self.assertRaises(ValueError):paired(q,wrong)
        wrong=copy.deepcopy(k);wrong["settings"]["diagnostic_inner_flows"]=2
        with self.assertRaises(ValueError):paired(q,wrong)
        wrong=copy.deepcopy(k);wrong["benchmark_harness_sha256"]="different"
        self.assertFalse(compatible_reference_provenance(q,wrong))
        wrong=copy.deepcopy(k);wrong["binary_sha256"]="different"
        self.assertFalse(compatible_reference_provenance(q,wrong))
        full=k.pop("benchmark_harness_sha256")
        prefix="ce3542e22712c662ba696d9cac9ac57ea783d806e736167a3ad8e807dacdc1ed"
        k["benchmark_harnesses"]=[full,prefix]
        for r in k["runs"]:
            r["benchmark_harness_sha256"]=full if r["case"]=="clean" else prefix
            if r["case"]!="clean":
                r.update(verification_scope="measurement_prefix",drain_completed=False)
                r["verified_bytes"]-=r["duration"]["drain_bytes"]
                r["duration"]["drain_bytes"]=0
        self.assertEqual(len(paired(q,k)),3)
        invalid=copy.deepcopy(k)
        run=next(r for r in invalid["runs"] if r["case"]!="clean")
        run["drain_completed"]=True
        with self.assertRaises(RuntimeError):paired(q,invalid)
        invalid=copy.deepcopy(k)
        next(r for r in invalid["runs"] if r["case"]!="clean")["benchmark_harness_sha256"]="unapproved"
        self.assertFalse(compatible_reference_provenance(q,invalid))

    def test_pair_only_identical_raw_profiles(self):
        from compare import paired, chart
        import xml.etree.ElementTree as ET
        x={"schema":2,"complete":True,"environment":{"cpu":"test"},
           "settings":{"backend":"direct-qtcp","topology":"one","rtt_ms":300,"link_mtu":1500,
                       "bottleneck_mbps":2000,"payload_mib":2048,"rate_mbps":1000,
                       "protocol":"bare","tls":"none","cases":["clean"],"seeds":[9271],
                       "native_gso":False},
           "runs":[{"case":"clean","seed":9271,"loss_percent":0,"jitter_ms":0,"reorder_percent":0,
                    "verified_bytes":2147483648,"verification":"exact","netdev_offloads":{},
                    "body":{"mbps":800},"p999_delivery_gap_ms":5}]}
        y=copy.deepcopy(x)
        y["settings"]["backend"]="tcp-brutal"
        y["runs"][0]["body"]["mbps"]=700
        rows=paired(x,y)
        self.assertEqual(rows[0]["reference_mbps"],700)
        rendered=ET.fromstring(chart(rows,x["settings"],"tcp-brutal"))
        ns={"svg":"http://www.w3.org/2000/svg"}
        self.assertEqual(len(rendered.findall(".//svg:rect",ns)),5) # background, legend, two bars
        self.assertIn("700.0",[e.text for e in rendered.findall(".//svg:text",ns)])
        y["settings"]["rate_mbps"]=900
        with self.assertRaises(ValueError):paired(x,y)
        y["settings"]["rate_mbps"]=1000
        y["settings"]["backend"]="tunnel"
        with self.assertRaises(ValueError):paired(x,y)
        y["settings"]["backend"]="tcp-brutal"
        x["schema"]=1
        x["source_commit"]=y["source_commit"]="same"
        y["environment"]["host_tcp_mem_pages"]=[21057,28079,42114]
        y["settings"]["tuning"]="kernel default autotuning; TCP_NODELAY"
        self.assertEqual(paired(x,y)[0]["reference_mbps"],700)
        y["source_commit"]="different"
        with self.assertRaises(ValueError):paired(x,y)


class DurationTests(unittest.TestCase):
    @staticmethod
    def snapshot(total,*_):
        now=time.monotonic()
        return (now,total,0,0,0)

    def test_duration_protocol_verifies_drain_and_partial_boundaries(self):
        blob=b"".join(i.to_bytes(8,"big")+b for i,b in enumerate(fixture()[:2]))
        a,b=socket.socketpair()
        a.settimeout(3);b.settimeout(3)
        errors=[]
        def server():
            try:
                with a:duration_serve(a,blob)
            except BaseException as exc:errors.append(exc)
        thread=threading.Thread(target=server)
        thread.start()
        with b, patch("tunnel.snap",self.snapshot),patch("tunnel.rss",lambda _:0),patch("tunnel.os.sysconf",lambda _:100),contextlib.redirect_stdout(io.StringIO()):
            result=duration_receive(b,blob,.02,.05,1,2,self.snapshot(0))
        thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertFalse(errors)
        verify_duration_result(result,.02,.05)
        self.assertGreater(result["body"]["bytes"],0)
        self.assertGreaterEqual(result["duration"]["drain_bytes"],0)
        self.assertEqual(result["verified_bytes"]%CHUNK,0)
        invalid=copy.deepcopy(result)
        invalid["measurement_window_complete"]=False
        with self.assertRaises(RuntimeError):verify_duration_result(invalid,.02,.05)

    def test_measurement_prefix_checks_partial_block_without_drain(self):
        blob=b"".join(i.to_bytes(8,"big")+b for i,b in enumerate(fixture()[:2]))
        for corrupt in (False,True):
            with self.subTest(corrupt=corrupt):
                a,b=socket.socketpair()
                def server():
                    with a:
                        a.recv(1)
                        block=duration_block(blob,0)[:1234]
                        if corrupt:block=bytes([block[0]^1])+block[1:]
                        a.sendall(block)
                        time.sleep(.15)
                thread=threading.Thread(target=server);thread.start()
                with b,patch("tunnel.snap",self.snapshot),patch("tunnel.rss",lambda _:0),patch("tunnel.os.sysconf",lambda _:100),contextlib.redirect_stdout(io.StringIO()):
                    if corrupt:
                        with self.assertRaisesRegex(RuntimeError,"prefix verification failed"):
                            duration_receive(b,blob,.02,.04,1,2,self.snapshot(0),prefix_only=True)
                    else:
                        result=duration_receive(b,blob,.02,.04,1,2,self.snapshot(0),prefix_only=True)
                        self.assertEqual(result["verified_bytes"],1234)
                        self.assertEqual(result["verification_scope"],"measurement_prefix")
                        self.assertFalse(result["drain_completed"])
                        verify_duration_result(result,.02,.04,allow_prefix=True)
                        with self.assertRaises(RuntimeError):verify_duration_result(result,.02,.04)
                thread.join(3)
                self.assertFalse(thread.is_alive())

    def test_duration_rejects_premature_eof(self):
        blob=b"".join(i.to_bytes(8,"big")+b for i,b in enumerate(fixture()[:2]))
        a,b=socket.socketpair()
        def server():
            with a:
                a.recv(1)
                a.sendall(duration_block(blob,0)[:CHUNK//2])
        thread=threading.Thread(target=server);thread.start()
        with b,patch("tunnel.snap",self.snapshot),patch("tunnel.rss",lambda _:0):
            with self.assertRaisesRegex(RuntimeError,"premature EOF"):
                duration_receive(b,blob,.1,.1,1,2,self.snapshot(0))
        thread.join(3)

    def test_matched_buffer_checks_actual_values(self):
        tx,rx=128*1024**2,256*1024**2
        q={"qtcp_buffers":{role:{"tx_bytes":tx,"rx_bytes":rx} for role in ("tx","rx")}}
        verify_matched_buffers(q,tx,rx)
        self.assertTrue(q["matched_buffers_verified"])
        k={role:{"tx_accounted_bytes":2*tx,"rx_accounted_bytes":2*rx,"rx_window_clamp_bytes":rx}
           for role in ("kernel_tx_buffers","kernel_tx_buffers_initial","kernel_rx_buffers","kernel_rx_buffers_initial")}
        verify_matched_buffers(k,tx,rx)
        k["kernel_rx_buffers"]["rx_window_clamp_bytes"]=rx+rx//4
        verify_matched_buffers(k,tx,rx) # Linux can evolve its clamp after establishment.
        k["kernel_rx_buffers_initial"]["rx_window_clamp_bytes"]+=1
        with self.assertRaises(RuntimeError):verify_matched_buffers(k,tx,rx)
        k["kernel_rx_buffers_initial"]["rx_window_clamp_bytes"]=rx
        k["kernel_rx_buffers"]["rx_accounted_bytes"]//=2
        with self.assertRaises(RuntimeError):verify_matched_buffers(k,tx,rx)


if __name__=="__main__":
    unittest.main()
