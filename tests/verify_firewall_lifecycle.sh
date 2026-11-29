#!/usr/bin/env bash
set -euo pipefail

# Hermetic test suite for deploy/setup-firewall.sh
# Verifies receipt-based ownership, firewalld rich-rule formats, subnet migration,
# unrelated rule preservation (including drop rules), query failure propagation,
# and removal verification failure paths.
#
# Traces to: [REQ-OP-001], [INV-001], [INV-002], [NFR-SEC-001], Gate L-02

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
FIREWALL_HELPER="${REPO_ROOT}/deploy/setup-firewall.sh"

TEST_TMP="$(mktemp -d /tmp/androgrid_firewall_test_XXXXXX 2>/dev/null || mktemp -d -t androgrid_firewall_test)"
trap 'rm -rf "${TEST_TMP}"' EXIT

MOCK_BIN="${TEST_TMP}/bin"
MOCK_STATE="${TEST_TMP}/state"
mkdir -p "${MOCK_BIN}" "${MOCK_STATE}"

# Create mock firewalld state files
RICH_RULES_FILE="${MOCK_STATE}/rich_rules"
PORTS_FILE="${MOCK_STATE}/ports"
RECEIPT_FILE="${MOCK_STATE}/owned-rules.tsv"
FAIL_FLAG="${MOCK_STATE}/simulate_fail"
touch "${RICH_RULES_FILE}" "${PORTS_FILE}"

export ANDROGRID_FIREWALL_RECEIPT="${RECEIPT_FILE}"

# Mock systemctl
cat << "SYS_EOF" > "${MOCK_BIN}/systemctl"
#!/usr/bin/env bash
if [ "$1" = "is-active" ] && [ "$3" = "firewalld" ]; then
    exit 0
fi
exit 1
SYS_EOF
chmod +x "${MOCK_BIN}/systemctl"

# Mock firewall-cmd
cat << 'FW_EOF' > "${MOCK_BIN}/firewall-cmd"
#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="$(dirname "$0")/../state"
RICH_RULES="${STATE_DIR}/rich_rules"
PORTS="${STATE_DIR}/ports"
FAIL_FLAG="${STATE_DIR}/simulate_fail"

if [ -f "$FAIL_FLAG" ] || [ "${MOCK_FIREWALL_FAIL_QUERY:-0}" = "1" ]; then
    exit 1
fi

case "${1:-}" in
    --get-default-zone)
        echo "public"
        exit 0
        ;;
    --reload)
        exit 0
        ;;
esac

# Check for --zone=... --list-ports or --list-rich-rules
for arg in "$@"; do
    case "$arg" in
        --list-ports)
            if [ -f "$PORTS" ]; then
                cat "$PORTS"
            fi
            exit 0
            ;;
        --list-rich-rules)
            if [ -f "$RICH_RULES" ]; then
                cat "$RICH_RULES"
            fi
            exit 0
            ;;
        --add-port=*)
            port="${arg#*=}"
            echo "$port" >> "$PORTS"
            exit 0
            ;;
        --remove-port=*)
            port="${arg#*=}"
            if [ -f "$PORTS" ]; then
                grep -v -F -x "$port" "$PORTS" > "${PORTS}.tmp" || true
                mv "${PORTS}.tmp" "$PORTS"
            fi
            exit 0
            ;;
        --add-rich-rule=*)
            rule="${arg#*=}"
            echo "$rule" >> "$RICH_RULES"
            exit 0
            ;;
        --remove-rich-rule=*)
            rule="${arg#*=}"
            if [ -f "$RICH_RULES" ]; then
                grep -v -F -x "$rule" "$RICH_RULES" > "${RICH_RULES}.tmp" || true
                mv "${RICH_RULES}.tmp" "$RICH_RULES"
            fi
            exit 0
            ;;
    esac
done

exit 0
FW_EOF
chmod +x "${MOCK_BIN}/firewall-cmd"

# Mock id
cat << "ID_EOF" > "${MOCK_BIN}/id"
#!/usr/bin/env bash
if [ "$1" = "-u" ]; then
    echo "0"
    exit 0
fi
exec /usr/bin/id "$@"
ID_EOF
chmod +x "${MOCK_BIN}/id"

export PATH="${MOCK_BIN}:${PATH}"

echo "=== Running Firewall Lifecycle Verification ==="

# ------------------------------------------------------------------------------
# Test 1: Fresh audit check reports missing rules
# ------------------------------------------------------------------------------
echo "==> Case 1: Checking missing rules on clean state..."
set +e
bash "${FIREWALL_HELPER}" --check
CHECK_RESULT=$?
set -e
if [ "$CHECK_RESULT" -eq 0 ]; then
    echo "FAIL: Expected check to fail on clean state, but got 0" >&2
    exit 1
fi
echo "PASS: Clean check correctly reported missing rules."

# ------------------------------------------------------------------------------
# Test 2: Apply scoped rules, verify receipt, and test unrelated rule preservation
# ------------------------------------------------------------------------------
echo "==> Case 2: Applying subnet-scoped rules and verifying unrelated rule preservation..."
# Add unrelated rules: an unrelated SSH port, an unrelated port 53530, and an unrelated DROP rule on 50051
echo 'rule family="ipv4" source address="10.99.0.1" port port="22" protocol="tcp" accept' > "${RICH_RULES_FILE}"
echo 'rule family="ipv4" source address="10.88.0.1" port port="50051" protocol="tcp" drop' >> "${RICH_RULES_FILE}"
echo "22/tcp" > "${PORTS_FILE}"
echo "53530/udp" >> "${PORTS_FILE}"

bash "${FIREWALL_HELPER}" --apply --subnet 192.168.1.0/24 -y

# Verify receipt was created and has 2 rules
if [ ! -f "${RECEIPT_FILE}" ]; then
    echo "FAIL: Expected receipt file ${RECEIPT_FILE} to exist!" >&2
    exit 1
fi
RECEIPT_LINES="$(wc -l < "${RECEIPT_FILE}")"
if [ "$RECEIPT_LINES" -ne 2 ]; then
    echo "FAIL: Expected 2 rules in receipt, got $RECEIPT_LINES" >&2
    exit 1
fi

# Verify unrelated rules preserved
if ! grep -q 'port="22"' "${RICH_RULES_FILE}"; then
    echo "FAIL: Unrelated rich rule 22 was unexpectedly purged!" >&2
    exit 1
fi
if ! grep -q 'drop' "${RICH_RULES_FILE}"; then
    echo "FAIL: Unrelated DROP rule on 50051 was unexpectedly purged!" >&2
    exit 1
fi
if ! grep -q '22/tcp' "${PORTS_FILE}"; then
    echo "FAIL: Unrelated port 22 was unexpectedly purged!" >&2
    exit 1
fi
if ! grep -q '53530/udp' "${PORTS_FILE}"; then
    echo "FAIL: Unrelated port 53530/udp was unexpectedly purged!" >&2
    exit 1
fi

# Verify newly applied AndroGrid rules exist
if ! grep -q 'source address="192.168.1.0/24"' "${RICH_RULES_FILE}"; then
    echo "FAIL: Scoped 192.168.1.0/24 rule was not added!" >&2
    exit 1
fi
echo "PASS: Scoped rules applied; receipt created; unrelated rules preserved."

# ------------------------------------------------------------------------------
# Test 3: Audit check with exact subnet matching
# ------------------------------------------------------------------------------
echo "==> Case 3: Verifying exact policy check..."
bash "${FIREWALL_HELPER}" --check --subnet 192.168.1.0/24

set +e
bash "${FIREWALL_HELPER}" --check --subnet 10.0.0.0/24
WRONG_SUBNET_RESULT=$?
set -e
if [ "$WRONG_SUBNET_RESULT" -eq 0 ]; then
    echo "FAIL: Check passed for 10.0.0.0/24 when only 192.168.1.0/24 was configured!" >&2
    exit 1
fi
echo "PASS: Exact policy audit accurately detects subnet mismatch."

# ------------------------------------------------------------------------------
# Test 4: Reconcile subnet from A to B via receipt
# ------------------------------------------------------------------------------
echo "==> Case 4: Reconciling subnet migration from 192.168.1.0/24 to 10.0.0.0/24..."
bash "${FIREWALL_HELPER}" --apply --subnet 10.0.0.0/24 -y

# Verify old subnet 192.168.1.0/24 is gone
if grep -q '192.168.1.0/24' "${RICH_RULES_FILE}"; then
    echo "FAIL: Old subnet rule 192.168.1.0/24 was not purged during migration!" >&2
    exit 1
fi
# Verify new subnet 10.0.0.0/24 is present
if ! grep -q 'source address="10.0.0.0/24"' "${RICH_RULES_FILE}"; then
    echo "FAIL: New subnet rule 10.0.0.0/24 was not applied!" >&2
    exit 1
fi
# Verify receipt updated to new subnet
if grep -q '192.168.1.0/24' "${RECEIPT_FILE}"; then
    echo "FAIL: Receipt still contains old subnet 192.168.1.0/24!" >&2
    exit 1
fi
if ! grep -q '10.0.0.0/24' "${RECEIPT_FILE}"; then
    echo "FAIL: Receipt does not contain new subnet 10.0.0.0/24!" >&2
    exit 1
fi
# Verify unrelated rule still intact
if ! grep -q 'port="22"' "${RICH_RULES_FILE}"; then
    echo "FAIL: Unrelated rule removed during subnet migration!" >&2
    exit 1
fi
if ! grep -q 'drop' "${RICH_RULES_FILE}"; then
    echo "FAIL: Unrelated DROP rule removed during subnet migration!" >&2
    exit 1
fi
echo "PASS: Subnet migration successfully reconciled old rules and preserved unrelated rules."

# ------------------------------------------------------------------------------
# Test 5: Removal, absence verification, and receipt cleanup
# ------------------------------------------------------------------------------
echo "==> Case 5: Removing AndroGrid rules..."
bash "${FIREWALL_HELPER}" --remove -y

# Verify receipt file was removed
if [ -f "${RECEIPT_FILE}" ]; then
    echo "FAIL: Receipt file still exists after remove!" >&2
    exit 1
fi

# Verify AndroGrid rules are gone
if grep -E 'port port=["'\'']?(50051|5353)["'\'']?' "${RICH_RULES_FILE}" | grep 'accept'; then
    echo "FAIL: Rich rules still contain 50051 or 5353 accept after remove!" >&2
    exit 1
fi
# Verify unrelated rules are STILL intact
if ! grep -q 'port="22"' "${RICH_RULES_FILE}"; then
    echo "FAIL: Unrelated rule removed during remove!" >&2
    exit 1
fi
if ! grep -q 'drop' "${RICH_RULES_FILE}"; then
    echo "FAIL: Unrelated drop rule removed during remove!" >&2
    exit 1
fi
if ! grep -q '53530/udp' "${PORTS_FILE}"; then
    echo "FAIL: Unrelated port 53530/udp removed during remove!" >&2
    exit 1
fi
echo "PASS: Removal cleared AndroGrid rules, removed receipt, and preserved unrelated rules."

# ------------------------------------------------------------------------------
# Test 6: Removal failure detection (truthful reporting)
# ------------------------------------------------------------------------------
echo "==> Case 6: Verifying removal failure detection when rules remain..."
# Re-apply rules
bash "${FIREWALL_HELPER}" --apply --subnet 10.0.0.0/24 -y
# Make firewall-cmd ignore remove commands so rules remain
cat << 'FW_FAIL_EOF' > "${MOCK_BIN}/firewall-cmd"
#!/usr/bin/env bash
case "${1:-}" in
    --get-default-zone) echo "public"; exit 0 ;;
    --reload) exit 0 ;;
esac
for arg in "$@"; do
    case "$arg" in
        --list-rich-rules)
            echo 'rule family="ipv4" source address="10.0.0.0/24" port port="50051" protocol="tcp" accept'
            exit 0
            ;;
        --list-ports) exit 0 ;;
        --remove-rich-rule=*) exit 0 ;; # Pretend success but don't delete
    esac
done
exit 0
FW_FAIL_EOF

set +e
bash "${FIREWALL_HELPER}" --remove -y
REMOVE_FAIL_RESULT=$?
set -e
if [ "$REMOVE_FAIL_RESULT" -eq 0 ]; then
    echo "FAIL: Expected remove to exit with error when rules remained, but got 0!" >&2
    exit 1
fi
echo "PASS: Removal failure correctly detected and returned non-zero exit code."

# ------------------------------------------------------------------------------
# Test 7: Query failure detection (fail immediately on firewall-cmd errors)
# ------------------------------------------------------------------------------
echo "==> Case 7: Verifying query failure detection..."
export MOCK_FIREWALL_FAIL_QUERY=1
set +e
bash "${FIREWALL_HELPER}" --check
QUERY_FAIL_RESULT=$?
set -e
unset MOCK_FIREWALL_FAIL_QUERY
if [ "$QUERY_FAIL_RESULT" -eq 0 ]; then
    echo "FAIL: Expected check to fail when queries fail, but got 0!" >&2
    exit 1
fi
echo "PASS: Query failure correctly halted execution with non-zero exit code."

echo "=== All Firewall Lifecycle Verification Tests PASSED ==="
