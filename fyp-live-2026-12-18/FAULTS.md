# Faults injected into namespace fyp-bank
Cluster: ci-ln-n5v4lpk-76ef8.aws-3.ci.openshift.org (OpenShift 4.21.42, OVN-Kubernetes, 6 nodes)
Date: 2026-12-18

## Pods
| pod | IP | node | image |
|---|---|---|---|
| web-portal   | 10.131.0.23 | ip-10-0-119-130 | ubi8/ubi-minimal:8.4 |
| payments-api | 10.131.0.25 | ip-10-0-119-130 | ubi8/ubi-minimal:8.4 |
| ledger-db    | 10.131.0.20 | ip-10-0-119-130 | hello-openshift |
| accounts-api | 10.131.0.21 | ip-10-0-119-130 | hello-openshift |
| auth-svc     | 10.131.0.22 | ip-10-0-119-130 | hello-openshift |
| decoy-db     | 10.128.2.17 | ip-10-0-58-187  | hello-openshift |
| legacy-batch | 10.128.2.18 | ip-10-0-58-187  | ubi8/ubi-minimal:8.4 |

## The five injected faults
| # | Fault | Mechanism | Expected TCP state | What the tool should report |
|---|---|---|---|---|
| 1 | Wrong destination | payments-api calls decoy-db 10.128.2.17:8080; expected.json says ledger-db | SF, it succeeds | expected ledger-db, saw 10.128.2.17 |
| 2 | Connection refused | payments-api calls ledger-db pod IP 10.131.0.20 on closed port 9999 | REJ | connection refused |
| 3 | Silently dropped | NetworkPolicy accounts-api-allow-portal-only permits ingress to accounts-api only from web-portal; payments-api calls it anyway | S0 | no reply to SYN |
| 4 | Unknown destination | payments-api calls 10.0.250.250:8080, an address with no pod | S0 | matches no known pod |
| 5 | Vulnerable image | web-portal, payments-api and legacy-batch run ubi8/ubi-minimal:8.4, a 2021 image | n/a | CVEs marked on three pods |

Healthy traffic drawn for contrast: web-portal to accounts-api:8080 and auth-svc:8080 (both allowed),
payments-api to ledger-db:8080 (the correct destination, which also happens on every loop).

## Image digests a scan has to match
- registry.access.redhat.com/ubi8/ubi-minimal@sha256:4d6547bbb7c5fe0f0d37b491c0c1975ff96bf4cf1c26dd665e3a5d70918b5564  (the vulnerable one, 3 pods)
- quay.io/openshifttest/hello-openshift@sha256:1e70b596c05f46425c39add70bf749177d78c1e98b2893df4e5ae3883c2ffb5e  (4 pods)

## Note on collection method
The capture was taken with `oc debug node` using quay.io/openshift/origin-network-tools, which runs a
temporary privileged pod on the node. Nothing is installed and the pod is removed afterwards, but it is
privileged while it runs, which is a qualification on success criterion S7 and is recorded here rather
than glossed over. RHCOS nodes carry no tcpdump of their own.

---

# Results: what the tool found

Loaded in the browser as three files at once (must-gather zip + pcap + expected.json),
138 pods, 13,028 packets read in the page, no console errors.

| # | Fault | Detected | Reported as |
|---|---|---|---|
| 1 | Wrong destination | YES | payments-api expected ledger-db (10.131.0.20) on port 8080, saw 10.128.2.17 |
| 2 | Connection refused | YES | payments-api to ledger-db:9999 connection refused (REJ x8) |
| 3 | Silently dropped | YES | payments-api to accounts-api:8080 no reply to SYN (S0 x9) |
| 4 | Unknown destination | YES | payments-api talks to 10.0.250.250:8080, which matches no known pod |
| 5 | Vulnerable image | NOT TESTED | no scanner was available, see below |

Four of four network faults found. The three TCP outcomes were distinguished correctly:
REJ for the refused port, S0 for both the policy drop and the black hole, SF for the
connection that succeeded but went to the wrong place.

# Two false positives, recorded rather than hidden

1. SERVICE ADDRESS READ AS A WRONG DESTINATION. web-portal reaches accounts-api through its
   Service, so the capture shows both 172.30.103.243 (the ClusterIP) and 10.131.0.21 (the pod).
   The rules name the pod, so the ClusterIP leg is flagged as a mismatch even though it is the
   same, correct connection. This is the pre-NAT and post-NAT limitation already recorded in the
   report, now demonstrated on real traffic. Fixing it needs the Service endpoint data, so that a
   ClusterIP can be resolved to the pods behind it before the rule is applied.

2. THE RULE IS COARSER THAN THE FAULT. A rule saying payments-api should reach ledger-db on 8080
   causes every other destination that pod reaches on 8080 to be reported as a mismatch, so faults
   3 and 4 are each reported twice, once in their own words and once as a mismatch. The rule
   behaves as specified; the specification conflates "this connection went to the wrong place"
   with "this source also talks to other things".

# Two findings about collection itself

1. oc adm must-gather DOES NOT COLLECT USER NAMESPACES. It gathers platform namespaces only, so
   fyp-bank was absent from a 169 MB archive and the first model had zero of these pods in it.
   A user namespace needs `oc adm inspect ns/<name>`, whose output has the same tree shape and can
   be merged into the must-gather. Any workflow built on must-gather alone cannot see user
   workload at all.

2. RHCOS CARRIES NO tcpdump. The capture needs `oc debug node` with an image that has it, such as
   quay.io/openshift/origin-network-tools. That is a temporary privileged pod. Nothing is installed
   and it is removed afterwards, but it is privileged while it runs, which qualifies criterion S7.

# How this was collected

    oc adm must-gather --dest-dir=mg
    oc adm inspect ns/fyp-bank --dest-dir=inspect
    cp -r inspect/namespaces/fyp-bank mg/quay-io-*/namespaces/
    oc debug node/ip-10-0-119-130.ec2.internal --image=quay.io/openshift/origin-network-tools:latest \
      -- sh -c 'timeout 80 tcpdump -i any -s0 -nn -w /tmp/cap.pcap "tcp and (net 10.128.0.0/14 or host 10.0.250.250)"'

---

# CVE data: where it came from

No scanner was run. Trivy could not be installed in this environment, so the two scan files
below were built from data that already states which CVEs affect which image. Each file records
its own provenance in Metadata.DataSource. They use the Trivy JSON schema because that is what
the viewer reads; they are NOT Trivy output and must not be described as such in the report.

| file | CVEs | pods | source |
|---|---|---|---|
| scan-ubi8-minimal-8.4.json | 92 | 3 | Red Hat Container Catalog vulnerability list for digest sha256:4d6547bb..., which is the digest actually running. This is Red Hat's own assessment of that exact image. |
| scan-discovery-ui-rhel9-1788206196.json | 5 | 1 | CVE ids asserted by the annotations in cve-test/vulnerable-workloads.yaml, with severity, CVSS and CWE filled in from network_cves.json |
| scan-subctl-rhel9-1788105072.json | 8 | 1 | same |

The ubi-minimal figures are vendor data and can be cited as such. The two cve-test files restate
a mapping that vulnerable-workloads.yaml already asserts; they are only as good as that file and
should be described as a curated list, not as a scan result. To make criterion S4 defensible,
re-run with a real scanner and compare against these.

# Result with CVE data loaded

    140 pods, 0 critical, 48 high, 39 bad flows, 13 recorded faults

CVEs attached to exactly five pods and no others:
  cve-test/discovery-ui-vuln    5 CVE(s), worst Important, CWE-22 path traversal
  cve-test/subctl-vuln          8 CVE(s), worst Important, CWE-732 permissions
  fyp-bank/web-portal          92 CVE(s)  |  these three run ubi8/ubi-minimal:8.4
  fyp-bank/payments-api        92 CVE(s)  |  freshness grade F in the Red Hat
  fyp-bank/legacy-batch        92 CVE(s)  |  catalog, so the count is unsurprising

The critical/high filter narrows 140 pods to exactly those five. Matching is by image digest, so
the four pods running hello-openshift carry nothing, which is correct.

Note: feed enrichment reported "13 of 1,000 records name a CVE the scan found, 0 added anything
new". That is expected here, because the CWE and CVSS from the feed were already written into the
two cve-test files when they were built. Against a real scanner's output the feed would have
something to add.
