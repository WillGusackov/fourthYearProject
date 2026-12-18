# Live cluster run, 18 December 2026

Cluster: ci-ln-n5v4lpk-76ef8.aws-3 (OpenShift 4.21.42, OVN-Kubernetes, 6 nodes), ephemeral CI.
Read FAULTS.md for what was injected, what was found, and where the CVE data came from.

## Reproduce the view
Open projectFolder/topology.html in a browser, click "Choose files", and select all of:

    must-gather-fyp-2026-12-18.zip      cluster state, both namespaces merged in
    fyp-capture.pcap                    13,028 packets from the worker node
    expected.json                       3 connection rules
    scan-ubi8-minimal-8.4.json          92 CVEs, Red Hat Container Catalog, by digest
    scan-discovery-ui-rhel9-*.json      5 CVEs, from the workload annotations
    scan-subctl-rhel9-*.json            8 CVEs, from the workload annotations
    ../network_cves.json                optional, fills in CWE and CVSS where a scan gave none

Expect: 140 pods, 0 critical, 48 high, 4 injected network faults found, CVEs on 5 pods.

## Or rebuild the model first
    python3 build_data.py --must-gather <unpacked> --pcap fyp-capture.pcap \
        --expected expected.json --trivy scan-ubi8-minimal-8.4.json -o data.json

## Payload analysis over the same capture
    cd ../digcap && ./digcap_analyzer.sh ../fyp-live-2026-12-18/fyp-capture.pcap
Expect: no CVE payload patterns matched, 285 patterns checked, no port scan warning.

## Known false positives, see FAULTS.md
1. A connection through a Service is flagged as a wrong destination, because the capture shows
   both the cluster address and the pod address for the same correct connection.
2. An expected-connections rule flags every other destination that source reaches on that port,
   so two faults are each reported twice.
