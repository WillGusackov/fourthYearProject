#!/bin/bash
# Generate detection patterns from Red Hat CVE data
#
# Usage:
#   ./cve_pattern_generator.sh                  ask how many CVEs to download, then analyse
#   ./cve_pattern_generator.sh 500              download 500 CVEs without prompting
#   ./cve_pattern_generator.sh some_cves.json   analyse a file that already exists (offline)
#
# Classification is driven by the CWE field first and the bugzilla_description
# only as a fallback. A CWE ID is structured data that Red Hat assigns, so it is
# a far more reliable signal than grepping English prose.

API_URL="https://access.redhat.com/hydra/rest/securitydata/cve.json"
PER_PAGE_MAX=1000          # the API will not return more than this many records per page
DEFAULT_CVE_FILE="network_cves.json"
OUTPUT_FILE="cve_patterns.txt"

for tool in curl jq; do
    if ! command -v "$tool" > /dev/null 2>&1; then
        echo "Missing required tool: $tool"
        exit 1
    fi
done

OFFLINE_FILE=""
cve_requests=""
if [ -n "$1" ]; then
    case "$1" in
        *[!0-9]*) OFFLINE_FILE="$1" ;;   # anything not all digits is a file name
        *)        cve_requests="$1" ;;   # all digits is a record count
    esac
fi

if [ -n "$OFFLINE_FILE" ]; then
    # A file was passed in, so analyse that and do not touch the network.
    CVE_FILE="$OFFLINE_FILE"
    if [ ! -f "$CVE_FILE" ]; then
        echo "CVE file not found: $CVE_FILE"
        exit 1
    fi
    echo "Using existing CVE file: $CVE_FILE (skipping download)"
else
    CVE_FILE="$DEFAULT_CVE_FILE"
    echo "~~~ Creating $CVE_FILE ~~~"
    if [ -z "$cve_requests" ]; then
        read -r -p "Test against how many CVEs? tip (start with 100): " cve_requests
    fi

    case "$cve_requests" in
        ''|*[!0-9]*)
            echo "Please enter a positive whole number, for example 100."
            exit 1
            ;;
    esac
    if [ "$cve_requests" -lt 1 ]; then
        echo "Please enter a number of at least 1."
        exit 1
    fi

    # The API caps one response at PER_PAGE_MAX records, so page through it
    # until we actually have as many records as were asked for.
    # page=N means "skip the first N-1 pages", so PAGE_SIZE has to stay the
    # same on every request or the pages overlap and we collect duplicates.
    PAGE_SIZE=$cve_requests
    if [ "$PAGE_SIZE" -gt "$PER_PAGE_MAX" ]; then
        PAGE_SIZE=$PER_PAGE_MAX
    fi

    PAGE_DIR=$(mktemp -d) || exit 1
    page=1
    fetched=0
    while [ "$fetched" -lt "$cve_requests" ]; do
        echo "Fetching page $page ($PAGE_SIZE records per page)..."
        # zero padded so that "page_10" still sorts after "page_9" in the glob below
        PAGE_FILE=$(printf "%s/page_%04d.json" "$PAGE_DIR" "$page")
        if ! curl -sf "${API_URL}?per_page=${PAGE_SIZE}&page=${page}" -o "$PAGE_FILE"; then
            echo "Download failed on page $page. Check your network connection."
            rm -rf "$PAGE_DIR"
            exit 1
        fi
        got=$(jq 'if type == "array" then length else 0 end' "$PAGE_FILE")
        if [ "$got" -eq 0 ]; then
            rm -f "$PAGE_FILE"
            echo "The API has no more records to give; stopping at $fetched."
            break
        fi
        fetched=$(( fetched + got ))
        page=$(( page + 1 ))
        if [ "$got" -lt "$PAGE_SIZE" ]; then
            echo "Last page was short, so that is everything the API has."
            break
        fi
    done

    if [ "$fetched" -eq 0 ]; then
        echo "The API returned no CVE records at all."
        rm -rf "$PAGE_DIR"
        exit 1
    fi

    # The last page can overshoot, so trim to exactly what was asked for.
    jq -s --argjson n "$cve_requests" 'add | .[0:$n]' "${PAGE_DIR}"/page_*.json > "$CVE_FILE"
    rm -rf "$PAGE_DIR"
    SAVED=$(jq 'length' "$CVE_FILE")
    echo "Saved $SAVED CVE records to $CVE_FILE"
fi

echo "Generating detection patterns from CVE data..."
echo "..."

if ! jq -e 'type == "array"' "$CVE_FILE" > /dev/null 2>&1; then
    echo "$CVE_FILE is not a JSON array of CVE records."
    exit 1
fi

TOTAL_RECORDS=$(jq 'length' "$CVE_FILE")
CLASSIFIED=$(mktemp) || exit 1

# Extract CVEs and map to detection patterns, CWE first.
#
# The CWE field is structured data, so it is the primary signal. The
# bugzilla_description is only consulted for the two named families
# (Log4Shell, Shellshock) whose CWE class on its own does not say which
# wire payload to look for.
#
# A record can carry more than one CWE in a compound string such as
# "CWE-121->CWE-787" or "(CWE-125|CWE-787)", so pull out every CWE-nnn it
# mentions and match against that list instead of comparing the whole string.
# The sample of 1000 Red Hat records used for testing happened to contain only
# simple "CWE-nnn" values, but the compound forms do occur in the API, so the
# parser handles them rather than assuming.
#
# Each line is written as "source<TAB>pattern" so the summary below can say how
# many CVEs were classified by CWE and how many by description. Records that
# match nothing are tagged UNMAPPED so the coverage figure can report honestly
# on what was skipped.
if ! jq -r '
def hit($list): any(.cwes[]; . as $c | $list | index($c) != null);

.[] |
{
    cve: (.CVE // "UNKNOWN-CVE"),
    severity: (.severity // "unknown"),
    cwes: [ (.CWE // "") | scan("CWE-[0-9]+") ],
    text: ((.bugzilla_description // "") | ascii_downcase)
} |
# Map CWE to detection patterns. Ordered most specific first, so a record
# carrying both an injection CWE and a memory CWE lands on the injection.
if hit(["CWE-89", "CWE-564", "CWE-943"]) then
    ["cwe", "SQL_INJECTION|\(.cve)|\(.severity)|union.*select|or.*1.*=.*1|exec\\(|\\bor\\b.*=.*\\bor\\b"]
elif hit(["CWE-79", "CWE-80", "CWE-83", "CWE-87"]) then
    ["cwe", "XSS|\(.cve)|\(.severity)|<script|javascript:|onerror=|onload="]
elif hit(["CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-41", "CWE-73", "CWE-98", "CWE-641"]) then
    ["cwe", "PATH_TRAVERSAL|\(.cve)|\(.severity)|\\.\\./|\\.\\.\\\\|%2e%2e|/etc/passwd"]
elif hit(["CWE-502"]) then
    ["cwe", "DESERIALIZATION|\(.cve)|\(.severity)|rO0AB|aced0005|H4sI|\\$\\{jndi:"]
elif hit(["CWE-78", "CWE-77", "CWE-88"]) then
    ["cwe", "COMMAND_INJECTION|\(.cve)|\(.severity)|;\\s*cat\\s|;\\s*nc\\s|\\|\\s*sh|`.*`|\\$\\(.*\\)"]
elif hit(["CWE-94", "CWE-95", "CWE-917", "CWE-1336"]) then
    ["cwe", "CODE_INJECTION|\(.cve)|\(.severity)|\\$\\{.*\\}|#\\{.*\\}|\\{\\{.*\\}\\}|__import__|eval\\("]
elif hit(["CWE-611", "CWE-776", "CWE-827"]) then
    ["cwe", "XXE|\(.cve)|\(.severity)|<!ENTITY|<!DOCTYPE|SYSTEM|file://|php://filter"]
elif hit(["CWE-91"]) then
    ["cwe", "XML_INJECTION|\(.cve)|\(.severity)|<!\\[CDATA\\[|<\\?xml|&#x?[0-9a-f]+;"]
elif hit(["CWE-918"]) then
    ["cwe", "SSRF|\(.cve)|\(.severity)|169\\.254\\.169\\.254|localhost|127\\.0\\.0\\.1|metadata"]
elif hit(["CWE-444", "CWE-113"]) then
    ["cwe", "REQUEST_SMUGGLING|\(.cve)|\(.severity)|Transfer-Encoding:\\s*chunked|Content-Length:.*Content-Length:|Transfer-Encoding:\\s*.*,"]
elif hit(["CWE-93", "CWE-117"]) then
    ["cwe", "CRLF_INJECTION|\(.cve)|\(.severity)|%0d%0a|%0a%0d|\\r\\n\\r\\n|%0d|%0a"]
elif hit(["CWE-601"]) then
    ["cwe", "OPEN_REDIRECT|\(.cve)|\(.severity)|url=https?://|redirect=https?://|next=//|%2f%2f"]
elif hit(["CWE-352"]) then
    ["cwe", "CSRF|\(.cve)|\(.severity)|csrf|xsrf"]
# Two named families sit here, above the broader CWE classes below, because the
# payload on the wire is known exactly and is more specific than the class the
# CVE is filed under. The jndi test deliberately does not accept the word
# "log4j" on its own: a log4j CVE about TLS hostname checks is not Log4Shell,
# and matching the library name alone mislabels it.
elif (.text | contains("jndi")) then
    ["text", "LOG4SHELL|\(.cve)|\(.severity)|\\$\\{jndi:|jndi:ldap://|jndi:rmi://|jndi:dns://"]
elif (.text | contains("shellshock")) then
    ["text", "SHELLSHOCK|\(.cve)|\(.severity)|\\(\\)\\s*\\{|\\(\\)\\s*\\{\\s*:;"]
elif hit(["CWE-134"]) then
    ["cwe", "FORMAT_STRING|\(.cve)|\(.severity)|%n|%hn|(%[sxp]){4,}|%[0-9]{3,}[dxs]"]
elif hit(["CWE-74", "CWE-75", "CWE-76", "CWE-99"]) then
    ["cwe", "INJECTION|\(.cve)|\(.severity)|%00|\\$\\{|`.*`|\\x27.*--"]
elif hit(["CWE-915", "CWE-472", "CWE-642", "CWE-1321"]) then
    ["cwe", "MASS_ASSIGNMENT|\(.cve)|\(.severity)|__proto__|constructor\\.prototype|isAdmin\\s*[=:]|is_staff\\s*[=:]|__VIEWSTATE"]
elif hit(["CWE-172", "CWE-173", "CWE-176", "CWE-178", "CWE-179", "CWE-180", "CWE-181", "CWE-184", "CWE-692"]) then
    ["cwe", "FILTER_BYPASS|\(.cve)|\(.severity)|%25[0-9a-fA-F]{2}|%c0%a[ef]|%uff0e|\\.\\.%2f|\\.\\.%5c"]
elif hit(["CWE-140", "CWE-141", "CWE-147", "CWE-158", "CWE-166", "CWE-170"]) then
    ["cwe", "DELIMITER_INJECTION|\(.cve)|\(.severity)|%00|\\\\x00|%2500|%0b"]
elif hit(["CWE-319", "CWE-523", "CWE-549"]) then
    ["cwe", "CLEARTEXT_CREDS|\(.cve)|\(.severity)|Authorization:\\s*Basic\\s|password=|passwd=|^USER\\s|^PASS\\s|AUTH\\s+LOGIN"]
elif hit(["CWE-287", "CWE-288", "CWE-290", "CWE-293", "CWE-294", "CWE-303", "CWE-304", "CWE-305", "CWE-306", "CWE-307", "CWE-798", "CWE-807", "CWE-1390"]) then
    ["cwe", "AUTH_BYPASS|\(.cve)|\(.severity)|X-Original-URL:|X-Rewrite-URL:|X-Forwarded-For:\\s*127\\.0\\.0\\.1|X-Forwarded-For:\\s*localhost|Authorization:\\s*Bearer\\s*$|admin:admin"]
elif hit(["CWE-200", "CWE-201", "CWE-209", "CWE-212", "CWE-213", "CWE-214", "CWE-215", "CWE-497", "CWE-498", "CWE-538"]) then
    ["cwe", "INFO_DISCLOSURE|\(.cve)|\(.severity)|BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]{10,}|Traceback \\(most recent|Exception in thread|AKIA[0-9A-Z]{16}|api[_-]?key\\s*[=:]"]
elif hit(["CWE-219", "CWE-425", "CWE-489", "CWE-548", "CWE-552"]) then
    ["cwe", "EXPOSED_ENDPOINT|\(.cve)|\(.severity)|/\\.git/|/\\.env|/actuator/|/debug/pprof|Index of /"]
elif hit(["CWE-346", "CWE-349", "CWE-350", "CWE-942", "CWE-1385"]) then
    ["cwe", "CORS_ORIGIN|\(.cve)|\(.severity)|Access-Control-Allow-Origin:\\s*\\*|Access-Control-Allow-Credentials:\\s*true|Origin:\\s*null|Sec-WebSocket-Origin:"]
elif hit(["CWE-345", "CWE-347", "CWE-354", "CWE-494", "CWE-829"]) then
    ["cwe", "INTEGRITY_CHECK|\(.cve)|\(.severity)|http://\\S+\\.rpm|http://\\S+\\.deb|http://\\S+\\.jar|http://\\S+\\.sh\\b|BEGIN PGP SIGNATURE"]
elif hit(["CWE-295", "CWE-296", "CWE-297", "CWE-298", "CWE-299", "CWE-326", "CWE-327", "CWE-328", "CWE-599", "CWE-757"]) then
    ["cwe", "TLS_TRUST|\(.cve)|\(.severity)|BEGIN CERTIFICATE|self.signed|CN=localhost|MD5with[A-Z]+|SHA1with[A-Z]+|TLS_RSA_WITH_RC4|TLS_RSA_WITH_NULL"]
elif hit(["CWE-400", "CWE-409", "CWE-606", "CWE-770", "CWE-771", "CWE-774", "CWE-775", "CWE-789", "CWE-1284"]) then
    ["cwe", "RESOURCE_EXHAUSTION|\(.cve)|\(.severity)|Content-Length:\\s*[0-9]{9,}|^[0-9a-fA-F]{7,}\\r?$|Range:\\s*bytes=([0-9]+-[0-9]*,){50,}"]
elif hit(["CWE-405", "CWE-407", "CWE-1050", "CWE-1333"]) then
    ["cwe", "ALGORITHMIC_DOS|\(.cve)|\(.severity)|[A-Za-z0-9]{2000,}|[\\(\\[\\{]{50,}|(%[0-9a-fA-F]{2}){500,}"]
else
    ["none", "UNMAPPED|\(.cve)|\(if (.cwes | length) == 0 then "no-CWE" else (.cwes | join(",")) end)"]
end |
# Joined by hand rather than with @tsv, because @tsv would escape every
# backslash in the regexes and corrupt the patterns.
"\(.[0])\t\(.[1])"
' "$CVE_FILE" > "$CLASSIFIED"; then
    echo "jq failed while reading $CVE_FILE."
    rm -f "$CLASSIFIED"
    exit 1
fi

# Column 1 is the classification source, column 2 is the pattern line itself.
awk -F'\t' '$1 != "none" { print $2 }' "$CLASSIFIED" > "$OUTPUT_FILE"

# Count patterns generated
PATTERN_COUNT=$(( $(wc -l < "$OUTPUT_FILE") ))
UNMAPPED_COUNT=$(( TOTAL_RECORDS - PATTERN_COUNT ))
BY_CWE=$(awk -F'\t' '$1 == "cwe"' "$CLASSIFIED" | wc -l)
BY_TEXT=$(awk -F'\t' '$1 == "text"' "$CLASSIFIED" | wc -l)

# Classes whose regexes are shape of traffic indicators (a huge length field, a
# pathological input, a certificate to inspect) rather than a literal exploit
# string. Counted separately so the coverage figure is not read as 100 percent
# exploit signatures.
HEURISTIC_RE='^(RESOURCE_EXHAUSTION|ALGORITHMIC_DOS|TLS_TRUST)\|'
HEURISTIC_COUNT=$(grep -cE "$HEURISTIC_RE" "$OUTPUT_FILE")
SIGNATURE_COUNT=$(( PATTERN_COUNT - HEURISTIC_COUNT ))

echo "-- Generated $PATTERN_COUNT detection patterns --"
echo "... Saved to: $OUTPUT_FILE"
echo ""

# Show breakdown by attack type
echo "Pattern Breakdown:"
cut -d'|' -f1 "$OUTPUT_FILE" | sort | uniq -c | sort -rn

echo ""
echo "CWE Summary:"
WITH_CWE=$(jq '[ .[] | select(((.CWE // "") | test("CWE-[0-9]+")) ) ] | length' "$CVE_FILE")
NO_CWE=$(( TOTAL_RECORDS - WITH_CWE ))
DISTINCT_CWE=$(jq -r '.[] | (.CWE // "") | scan("CWE-[0-9]+")' "$CVE_FILE" | sort -u | wc -l)
echo "  $WITH_CWE of $TOTAL_RECORDS records carry at least one CWE ID, $NO_CWE carry none."
echo "  $DISTINCT_CWE distinct CWE classes appear in this sample."
echo ""
echo "  Top 15 CWE classes overall:"
jq -r '.[] | (.CWE // "") | scan("CWE-[0-9]+")' "$CVE_FILE" |
    sort | uniq -c | sort -rn | head -15 | sed 's/^/    /'
echo ""
echo "  Classified by CWE:         $BY_CWE"
echo "  Classified by description: $BY_TEXT"
echo "  Not classified:            $UNMAPPED_COUNT"

echo ""
echo "Coverage:"
COVERAGE=$(jq -n --argjson m "$PATTERN_COUNT" --argjson t "$TOTAL_RECORDS" \
    'if $t == 0 then 0 else (($m * 1000 / $t) | round / 10) end')
echo "  $PATTERN_COUNT of $TOTAL_RECORDS CVE records produced a pattern ($COVERAGE%)."
echo "  Of those, $SIGNATURE_COUNT carry a literal payload signature and $HEURISTIC_COUNT are"
echo "  traffic heuristics (oversized length fields, pathological input, weak TLS"
echo "  handshakes). The heuristics flag traffic worth inspecting, they do not"
echo "  prove the CVE was exploited, so quote the two figures separately."
echo "  $UNMAPPED_COUNT records were skipped. Most of these are memory safety and"
echo "  resource bugs (out of bounds read/write, null deref, use after free,"
echo "  integer overflow) that leave no fixed string in a packet payload, so"
echo "  there is nothing honest to grep for. Local only classes such as TOCTOU"
echo "  races, symlink handling and privilege granularity are skipped for the"
echo "  same reason, as is authorisation logic (IDOR and missing access checks),"
echo "  where the request on the wire looks exactly like a legitimate one."
echo "  Low coverage here is expected."
echo ""
echo "  Top 10 unmapped CWE classes:"
awk -F'\t' '$1 == "none" { print $2 }' "$CLASSIFIED" |
    cut -d'|' -f3 | sort | uniq -c | sort -rn | head -10 | sed 's/^/    /'

rm -f "$CLASSIFIED"

echo ""
echo "Now run ./digcap_analyzer.sh (pcap file)"
