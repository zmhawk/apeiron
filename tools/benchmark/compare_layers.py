#!/usr/bin/env python3
"""Compare bare Linux BBR with default qtcp and its TCP/H2 TLS tunnels."""
import argparse
import json
import math
import statistics
from html import escape
from pathlib import Path

from compare import device_loss_ok
from tunnel import verify_duration_result, verify_matched_buffers

PROFILES = (
    ("linux-bbr", "bare", "Linux BBR"),
    ("direct-qtcp", "bare", "裸 Apeiron"),
    ("tunnel", "tcp", "Apeiron TCP+TLS"),
    ("tunnel", "h2", "Apeiron H2+mTLS"),
)
COMMON = ("topology", "rtt_ms", "link_mtu", "bottleneck_mbps", "measurement",
          "warmup_seconds", "measure_seconds", "matched_buffers", "cases", "seeds", "diagnostics")


def combine_trials(records, cases=("clean", "loss", "harsh"), seeds=(9271, 9272)):
    """Combine sequential single-trial records of one unchanged profile."""
    if not records:
        raise ValueError("no trial records")
    common = records[0]
    settings = {k: v for k, v in common["settings"].items() if k not in ("cases", "seeds")}
    identity = ("schema", "source_commit", "binary_sha256", "benchmark_harness_sha256", "environment")
    trials = {}
    for item in records:
        if (not item.get("complete") or any(item[key] != common[key] for key in identity)
                or {k:v for k,v in item["settings"].items() if k not in ("cases","seeds")} != settings):
            raise ValueError("incomplete or unmatched trial record")
        declared={(case,seed) for case in item["settings"]["cases"] for seed in item["settings"]["seeds"]}
        actual={(r["case"],r["seed"]) for r in item["runs"]}
        if actual != declared or len(actual)!=len(item["runs"]):
            raise ValueError("declared and actual trial set differ")
        for r in item["runs"]:
            key=(r["case"],r["seed"])
            if key in trials or r["verification"]!="exact":
                raise ValueError("duplicate or unverified trial")
            trials[key]=r
    if set(trials)!={(case,seed) for case in cases for seed in seeds}:
        raise ValueError("missing expected trials")
    runs=[trials[case,seed] for case in cases for seed in seeds]
    result={key:common[key] for key in identity}
    result.update(settings={**settings,"cases":list(cases),"seeds":list(seeds)},runs=runs,complete=True)
    result["summary"]={case:{
        key:statistics.mean(r["body"]["mbps"] if key=="body_mbps" else r[key]
                            for r in runs if r["case"]==case)
        for key in ("body_mbps","p999_delivery_gap_ms","max_delivery_gap_ms")} for case in cases}
    return result


def compare_layers(results):
    if len(results) != len(PROFILES):
        raise ValueError("four profiles required")
    ref = results[0]
    settings = ref["settings"]
    if (settings["rate_mbps"] != "auto" or settings["measurement"] != "duration"
            or len(settings["seeds"]) < 2 or not settings["cases"]):
        raise ValueError("default auto mode and paired duration trials required")
    expected = {(case, seed) for case in settings["cases"] for seed in settings["seeds"]}
    buffers = settings["matched_buffers"]
    if buffers["linux_accounting_factor"] != 2:
        raise ValueError("kernel buffer normalization differs")
    profiles = []
    for (backend, protocol, label), item in zip(PROFILES, results):
        x = item["settings"]
        if (not item.get("complete") or item["schema"] != 3
                or (x["backend"], x["protocol"]) != (backend, protocol)
                or x["rate_mbps"] != "auto" or x.get("native_gso")
                or x["native_gso_policy"] != ("kernel" if backend == "linux-bbr" else "auto")):
            raise ValueError(f"incorrect profile: {label}")
        expected_tls = "TLS 1.3 mutually pinned raw public key" if backend=="tunnel" else "none"
        if x.get("tls") != expected_tls:
            raise ValueError(f"unexpected TLS configuration: {label}")
        if (item["environment"] != ref["environment"]
                or not ref.get("benchmark_harness_sha256")
                or item["benchmark_harness_sha256"] != ref["benchmark_harness_sha256"]
                or any(x[key] != settings[key] for key in COMMON)):
            raise ValueError(f"mismatched benchmark configuration: {label}")
        # The kernel-only comparator does not execute qtcp. With the same
        # harness, verified capacities and machine, it may be reused; all
        # three qtcp profiles must still come from the same source revision.
        if backend != "linux-bbr" and item["source_commit"] != results[1]["source_commit"]:
            raise ValueError("qtcp profiles must use the same source revision")
        trials = {(run["case"], run["seed"]): run for run in item["runs"]}
        if len(trials) != len(item["runs"]) or set(trials) != expected:
            raise ValueError(f"missing or duplicate trials: {label}")
        for key, run in trials.items():
            if (not device_loss_ok(run) or not run.get("matched_buffers_verified")
                    or (backend in ("linux-bbr","tunnel") and run.get("comparison_memory_pressure",True))):
                raise ValueError(f"invalid lab or buffers: {label} {key}")
            verify_matched_buffers(run,buffers["tx_bytes"],buffers["rx_bytes"])
            verify_duration_result(run,settings["warmup_seconds"],settings["measure_seconds"])
            if backend != "linux-bbr" and not run["native_gso_trains"]["tx"]:
                raise ValueError(f"default Native GSO not observed: {label} {key}")
            if profiles:
                original=profiles[0][key]
                for field in ("loss_percent","jitter_ms","reorder_percent","netdev_offloads"):
                    if original[field]!=run[field]:
                        raise ValueError(f"unmatched {field}: {label} {key}")
        profiles.append(trials)
    return [
        {"case":case,"mbps":[statistics.mean(p[case,seed]["body"]["mbps"] for seed in settings["seeds"]) for p in profiles]}
        for case in settings["cases"]
    ]


def chart(rows, settings):
    title = "自动探速：裸协议与 Apeiron 隧道"
    palette = ("#777b84", "#1760b0", "#b97813", "#8762ad")
    labels = {"clean":("无损伤",""), "loss":("10% 丢包",""), "harsh":("10% 丢包","5 ms 抖动 · 1% 乱序")}
    unit = 125
    scale = math.ceil(max(settings["bottleneck_mbps"],*(max(r["mbps"]) for r in rows))/unit)*unit
    height = 152 + len(rows)*115
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="930" height="{height}" viewBox="0 0 930 {height}" role="img" aria-labelledby="title desc">',
           f'<title id="title">{title}</title><desc id="desc">有效实收吞吐，各方案按相同链路条件的两轮均值。</desc>',
           f'<rect x="0.5" y="0.5" width="929" height="{height-1}" rx="12" fill="#fff" stroke="#d3dbe6"/>',
           '<g font-family="system-ui,-apple-system,BlinkMacSystemFont,PingFang SC,Microsoft YaHei,Noto Sans CJK SC,sans-serif">']
    def txt(x,y,value,size=14,weight=400,anchor="start",color="#243248"):
        out.append(f'<text x="{x:.2f}" y="{y:.2f}" font-size="{size}" fill="{color}" font-weight="{weight}" text-anchor="{anchor}">{escape(str(value))}</text>')
    def rect(x,y,w,h,color):
        out.append(f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" rx="2" fill="{color}"/>')
    txt(24,35,title,23,700)
    txt(24,60,f'{settings["bottleneck_mbps"]} Mbps · RTT {settings["rtt_ms"]} ms · 预热 {settings["warmup_seconds"]:g}s + 测量 {settings["measure_seconds"]:g}s',13,color="#5c677a")
    for i,((_,_,label),color) in enumerate(zip(PROFILES,palette)):
        x=24+i*218
        rect(x,79,15,12,color);txt(x+23,90,label,14,600)
    for tick in range(0,scale+1,unit):
        x=200+610*tick/scale
        out.append(f'<line x1="{x:.2f}" y1="110" x2="{x:.2f}" y2="{height-47}" stroke="#d6dee9"/>')
        txt(x,height-24,tick,12,anchor="middle",color="#5c677a")
    for i,row in enumerate(rows):
        y=116+115*i
        first,second=labels[row["case"]]
        txt(24,y+42 if second else y+50,first,15,600)
        if second:txt(24,y+61,second,12,color="#5c677a")
        for j,(value,color) in enumerate(zip(row["mbps"],palette)):
            width=610*value/scale
            rect(200,y+24*j,width,20,color)
            txt(208+width,y+15+24*j,f"{value:.1f}",14,600)
        if i<len(rows)-1:out.append(f'<line x1="24" x2="906" y1="{y+105}" y2="{y+105}" stroke="#e9edf3"/>')
    txt(906,height-24,"实收 Mbps",12,anchor="end",color="#5c677a")
    return "\n".join(out+["</g>","</svg>",""])


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("results",type=Path,nargs="*",help="four combined profiles in order BBR, qtcp, TCP, H2")
    p.add_argument("--trials-dir",type=Path,help="directory of sequential layered-bbr26-*.json records")
    p.add_argument("--output-dir",type=Path,help="write four validated combined JSON records")
    p.add_argument("--svg",type=Path)
    args=p.parse_args()
    labels=("bbr","qtcp","tcp","h2")
    if args.trials_dir is not None:
        if args.results:p.error("use either combined profiles or --trials-dir")
        results=[combine_trials([json.loads(path.read_text()) for path in sorted(args.trials_dir.glob(f"layered-bbr26-{mode}-*.json"))]) for mode in labels]
    else:
        if len(args.results)!=4:p.error("provide four combined profile files or --trials-dir")
        results=[json.loads(path.read_text()) for path in args.results]
    rows=compare_layers(results)
    if args.output_dir:
        args.output_dir.mkdir(parents=True,exist_ok=True)
        for label,result in zip(labels,results):
            (args.output_dir/f"{label}.json").write_text(json.dumps(result,indent=2)+"\n")
    if args.svg:args.svg.write_text(chart(rows,results[0]["settings"]))
    print(json.dumps(rows,indent=2))
