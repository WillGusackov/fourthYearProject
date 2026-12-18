# Cluster Security Topology

Open `topology.html` in Chromium or Chrome. It starts with made-up sample data.
To see your own cluster, build a `data.json` and load it with **Open data.json**.
The page is a single file with no external scripts and sends nothing anywhere.

## 1. Collect

Pods and services. A default `oc adm must-gather` mostly covers `openshift-*`
namespaces, so for your own apps use inspect:

    oc adm inspect ns/bank --dest-dir=./mg

Traffic (either or both), captured while the apps are busy:

    oc debug node/worker-2          # then run tcpdump -nn -i any -w /host/tmp/w2.pcap
    zeek -C -r w2.pcap              # optional, writes conn.log

CVEs are not in a must-gather. Scan the images with Trivy:

    python3 build_data.py --must-gather mg -n bank --list-images
    trivy image --format json -o scan1.json IMAGE      # once per image

## 2. Expected connections (optional)

Copy `expected.example.json`. A pod that talks on that port to anything else is
drawn as a red mismatch. Names match exactly or by prefix (`bank/payments-api`
matches `bank/payments-api-7d9f...`). If apps connect through a Service, put the
service name in `dst` (for example `bank/ledger`).

## 3. Build

    pip install pyyaml              # tshark is also needed for --pcap
    python3 build_data.py --must-gather mg -n bank \
      --pcap w2.pcap --zeek conn.log \
      --trivy scan1.json --trivy scan2.json \
      --expected expected.json

## Reading the graph

| Mark | Meaning |
|---|---|
| Ring colour | worst CVE: dark red critical, orange high, yellow medium, green none loaded |
| Number badge | CVE count |
| ⇄ badge | network issue |
| Red dashed line | went somewhere unexpected |
| Orange dotted line | refused, reset or unanswered |

## Limits

- Green means no CVEs were loaded for that pod, not that it is safe.
- Host-network and finished pods are left out.
- Pod IPs get reused, so collect the pod list and the traffic at about the same time.
- Traffic captured before NAT shows the Service IP; after NAT, the pod IP.
- Up to 20,000 packets and Zeek rows are kept. Narrow with `-n` or a tcpdump filter.
- Treat `data.json` and captures as sensitive.
