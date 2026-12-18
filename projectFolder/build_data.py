#!/usr/bin/env python3
"""Turn must-gather, Zeek, pcap and Trivy output into data.json for topology.html.

Needs: PyYAML (pip install pyyaml); tshark only if you pass --pcap.
"""
import argparse, gzip, json, shutil, subprocess, sys
from collections import Counter
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is missing: pip install pyyaml")

LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
MAX_PACKETS = 20000


def k8s_objects(root, patterns, kind):
    """Yield unique objects of one kind from a must-gather tree."""
    seen = set()
    for pattern in patterns:
        for path in Path(root).rglob(pattern):
            try:
                doc = yaml.load(path.read_text(errors="replace"), Loader=LOADER)
            except yaml.YAMLError as err:
                print(f"skipped {path}: {err}", file=sys.stderr)
                continue
            if not isinstance(doc, dict):
                continue
            is_list = "items" in doc
            for obj in (doc["items"] or []) if is_list else [doc]:
                if obj.get("kind", kind) != kind:
                    continue
                meta = obj.get("metadata", {})
                key = (meta.get("namespace"), meta.get("name"))
                if key not in seen:
                    seen.add(key)
                    yield obj


def read_cluster(root, namespaces):
    nodes, pods, names = [], [], {}
    for n in k8s_objects(root, ["core/nodes/*.yaml", "core/nodes.yaml"], "Node"):
        meta = n["metadata"]
        ip = next((a["address"] for a in n.get("status", {}).get("addresses", [])
                   if a["type"] == "InternalIP"), "")
        roles = [k.split("/", 1)[1] for k in meta.get("labels", {})
                 if k.startswith("node-role.kubernetes.io/")]
        nodes.append({"name": meta["name"], "ip": ip, "role": ",".join(roles)})
        names[ip] = "node " + meta["name"]

    for p in k8s_objects(root, ["core/pods.yaml", "pods/*/*.yaml"], "Pod"):
        meta, spec, status = p["metadata"], p.get("spec", {}), p.get("status", {})
        ns = meta.get("namespace", "default")
        if namespaces and ns not in namespaces:
            continue
        # host-network pods share the node IP, so traffic cannot be told apart
        if spec.get("hostNetwork") or not status.get("podIP"):
            continue
        if status.get("phase") in ("Succeeded", "Failed"):
            continue
        cs = status.get("containerStatuses", [])
        pods.append({
            "id": f"{ns}/{meta['name']}", "name": meta["name"], "ns": ns,
            "node": spec.get("nodeName"), "ip": status["podIP"],
            "status": status.get("phase"),
            "restarts": sum(c.get("restartCount", 0) for c in cs),
            "images": [c["image"] for c in spec.get("containers", [])],
            "imageIDs": [c.get("imageID", "") for c in cs],
        })

    # "oc adm inspect" of one namespace has no Node objects, so take names from the pods
    have = {n["name"] for n in nodes}
    for name in sorted({p["node"] for p in pods if p["node"]} - have):
        nodes.append({"name": name, "ip": "", "role": ""})

    for s in k8s_objects(root, ["core/services.yaml", "services/*.yaml"], "Service"):
        ip = s.get("spec", {}).get("clusterIP")
        if ip and ip != "None":
            names[ip] = f"svc {s['metadata'].get('namespace')}/{s['metadata']['name']}"
    return nodes, pods, names


def read_zeek(path):
    """conn.log in either Zeek's TSV format or JSON lines, optionally gzipped."""
    opener = gzip.open if str(path).endswith(".gz") else open
    fields, sep = None, "\t"
    with opener(path, "rt", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("{"):
                yield json.loads(line)
            elif line.startswith("#separator"):
                sep = line.split(" ", 1)[1].encode().decode("unicode_escape")
            elif line.startswith("#fields"):
                fields = line.split(sep)[1:]
            elif not line.startswith("#") and fields:
                yield dict(zip(fields, line.split(sep)))


def read_pcap(path):
    if not shutil.which("tshark"):
        sys.exit("tshark is needed for --pcap (install wireshark-cli)")
    cols = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
            "udp.srcport", "udp.dstport", "frame.len", "_ws.col.Protocol",
            "_ws.col.Info", "tcp.flags"]
    cmd = ["tshark", "-n", "-r", str(path), "-Y", "ip && (tcp || udp) && !icmp",
           "-T", "fields", "-E", "separator=/t", "-E", "occurrence=l"]
    for c in cols:
        cmd += ["-e", c]
    run = subprocess.run(cmd, capture_output=True, text=True)
    if run.returncode:
        print(f"tshark warning for {path}: {run.stderr.strip()}", file=sys.stderr)
    for line in run.stdout.splitlines():
        v = dict(zip(cols, line.split("\t")))
        tcp = bool(v.get("tcp.srcport"))
        yield {
            "t": float(v["frame.time_epoch"]), "src": v["ip.src"], "dst": v["ip.dst"],
            "sport": int(v["tcp.srcport"] if tcp else v["udp.srcport"]),
            "dport": int(v["tcp.dstport"] if tcp else v["udp.dstport"]),
            "len": int(v["frame.len"]), "proto": v.get("_ws.col.Protocol", ""),
            "info": v.get("_ws.col.Info", ""),
            "flags": int(v.get("tcp.flags") or "0", 16), "tcp": tcp,
        }


def pcap_connections(packets):
    """Rebuild TCP connections from packets, only where the opening SYN was captured."""
    conns = {}
    for p in sorted(packets, key=lambda p: p["t"]):
        if not p["tcp"]:
            continue
        fwd = (p["src"], p["sport"], p["dst"], p["dport"])
        rev = (p["dst"], p["dport"], p["src"], p["sport"])
        syn, ack, rst = p["flags"] & 2, p["flags"] & 16, p["flags"] & 4
        if syn and not ack:
            conns.setdefault(fwd, {"state": "S0", "bytes": 0})
        key = fwd if fwd in conns else rev if rev in conns else None
        if key is None:
            continue
        c = conns[key]
        c["bytes"] += p["len"]
        if syn and ack:
            c["state"] = "SF"
        elif rst:
            if c["state"] == "S0":
                c["state"] = "REJ" if key == rev else "RSTOS0"
            elif c["state"] == "SF":
                c["state"] = "RSTR" if key == rev else "RSTO"
    for (src, _, dst, dport), c in conns.items():
        yield src, dst, dport, "tcp", c["state"], c["bytes"]


def add_flow(flows, src, dst, dport, proto, state, size):
    f = flows.setdefault((src, dst, dport, proto),
                         {"count": 0, "bytes": 0, "states": Counter()})
    f["count"] += 1
    f["bytes"] += size
    # "no reply" is normal for much UDP traffic, so only judge TCP states
    f["states"][state if proto == "tcp" else "OTH"] += 1


# Trivy reports a CVSS block per scoring body. Prefer NVD, then Red Hat, then
# whatever else is there, so the score shown next to a CVE is the one most
# readers will recognise.
CVSS_SOURCES = ("nvd", "redhat", "ghsa")
CVSS_KEYS = ("V3Score", "V40Score", "V4Score", "V2Score")


def trivy_cwes(v):
    """CweIDs is a list such as ["CWE-79"], but treat it as untrusted input."""
    ids = v.get("CweIDs")
    if isinstance(ids, str):
        ids = [ids]
    if not isinstance(ids, list):
        return []
    return [str(c) for c in ids if c]


def trivy_cvss(v):
    """Best base score Trivy offers for one vulnerability, or None."""
    scores = v.get("CVSS")
    if not isinstance(scores, dict):
        return None
    order = [s for s in CVSS_SOURCES if s in scores]
    order += [s for s in scores if s not in CVSS_SOURCES]
    for source in order:
        entry = scores.get(source)
        if not isinstance(entry, dict):
            continue
        for key in CVSS_KEYS:
            score = entry.get(key)
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                return float(score)
    return None


def read_trivy(files, pods):
    cves = []
    for path in files:
        report = json.loads(Path(path).read_text())
        image = report.get("ArtifactName", "")
        digests = {d.split("@")[-1] for d in
                   report.get("Metadata", {}).get("RepoDigests", []) + [image] if "sha256:" in d}
        hits = [p for p in pods if image in p["images"]
                or any(d in ref for d in digests for ref in p["imageIDs"] + p["images"])]
        if not hits:
            print(f"warning: no pod uses the image in {path} ({image})", file=sys.stderr)
        found = {}
        for result in report.get("Results", []):
            for v in result.get("Vulnerabilities") or []:
                found[(v["VulnerabilityID"], v.get("PkgName"))] = {
                    "id": v["VulnerabilityID"], "severity": v.get("Severity", "UNKNOWN"),
                    "pkg": v.get("PkgName"), "installed": v.get("InstalledVersion"),
                    "fixed": v.get("FixedVersion"), "title": v.get("Title", ""),
                    "cwes": trivy_cwes(v), "cvss": trivy_cvss(v)}
        cves += [{"pod": p["id"], **c} for p in hits for c in found.values()]
    return cves


def read_expected(path, pods, names):
    """Rules look like {"src": "bank/payments-api", "dst": "bank/ledger-db", "dport": 5432}."""
    def match(ref):
        ids = [p["id"] for p in pods if p["id"] == ref or p["id"].startswith(ref + "-")]
        ids += [ip for ip, n in names.items() if n == "svc " + ref]
        if not ids:
            print(f"warning: nothing matches '{ref}' in the expected rules", file=sys.stderr)
        return ids or [ref]
    return [{"src": s, "dst": d, "dport": r["dport"]}
            for r in json.loads(Path(path).read_text())
            for s in match(r["src"]) for d in match(r["dst"])]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--must-gather", required=True, help="extracted must-gather folder")
    ap.add_argument("-n", "--namespace", action="append", help="limit to namespace (repeatable)")
    ap.add_argument("--zeek", action="append", default=[], help="Zeek conn.log or conn.log.gz")
    ap.add_argument("--pcap", action="append", default=[], help="tcpdump/Wireshark capture")
    ap.add_argument("--trivy", action="append", default=[], help="Trivy JSON report")
    ap.add_argument("--expected", help="JSON file of expected connections")
    ap.add_argument("--list-images", action="store_true", help="print images to scan, then exit")
    ap.add_argument("-o", "--output", default="data.json")
    a = ap.parse_args()

    nodes, pods, names = read_cluster(a.must_gather, a.namespace)
    if not pods:
        sys.exit("No pods found. Check the folder and namespace names.")
    if a.list_images:
        print("\n".join(sorted({i for p in pods for i in p["images"]})))
        return

    pod_by_ip = {p["ip"]: p["id"] for p in pods}
    known = lambda ip: pod_by_ip.get(ip, ip)
    relevant = lambda s, d: s in pod_by_ip or d in pod_by_ip

    flows, zeek = {}, []
    for path in a.zeek:
        for r in read_zeek(path):
            src, dst = r.get("id.orig_h"), r.get("id.resp_h")
            if not relevant(src, dst):
                continue
            size = sum(int(r[k]) for k in ("orig_bytes", "resp_bytes")
                       if str(r.get(k, "")).isdigit())
            add_flow(flows, src, dst, int(r["id.resp_p"]), r.get("proto", "tcp"),
                     r.get("conn_state", "OTH"), size)
            zeek.append({**{k: r.get(k) for k in (
                "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                "proto", "conn_state")}, "ts": float(r["ts"]) if str(r["ts"]).replace(".", "").isdigit() else r["ts"]})

    packets = [p for path in a.pcap for p in read_pcap(path) if relevant(p["src"], p["dst"])]
    from_zeek = set(flows)
    for src, dst, dport, proto, state, size in pcap_connections(packets):
        if (src, dst, dport, proto) not in from_zeek:  # do not count twice
            add_flow(flows, src, dst, dport, proto, state, size)

    if len(packets) > MAX_PACKETS:
        print(f"warning: keeping the first {MAX_PACKETS} of {len(packets)} packets", file=sys.stderr)
    packets = [{k: v for k, v in p.items() if k not in ("flags", "tcp")}
               for p in sorted(packets, key=lambda p: p["t"])[:MAX_PACKETS]]

    data = {
        "meta": {"sample": False}, "nodes": nodes, "pods": pods, "names": names,
        "cves": read_trivy(a.trivy, pods), "packets": packets, "zeek": zeek[:MAX_PACKETS],
        "flows": [{"src": known(s), "dst": known(d), "dport": port, "proto": proto, **f}
                  for (s, d, port, proto), f in flows.items()],
        "expected": read_expected(a.expected, pods, names) if a.expected else [],
    }
    Path(a.output).write_text(json.dumps(data))
    print(f"wrote {a.output}: {len(pods)} pods, {len(data['flows'])} flows, "
          f"{len(data['cves'])} CVE entries, {len(packets)} packets")


if __name__ == "__main__":
    main()
