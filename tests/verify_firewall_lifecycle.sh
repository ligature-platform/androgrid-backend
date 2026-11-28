#!/usr/bin/env bash
set -euo pipefail

# Hermetic test suite for deploy/setup-firewall.sh
# Verifies firewalld rich-rule quote formats, line preservation, subnet reconciliation,
# unrelated rule preservation, and removal verification failure paths.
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
FAIL_FLAG="${MOCK_STATE}/simulate_fail"
touch "${RICH_RULES_FILE}" "${PORTS_FILE}"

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

if [ -f "$FAIL_FLAG" ]; then
    # Simulate command failure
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
                grep -v -F "$port" "$PORTS" > "${PORTS}.tmp" || true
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
                grep -v -F "$rule" "$RICH_RULES" > "${RICH_RULES}.tmp" || true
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
# Test 2: Apply scoped rules with double quotes and test unrelated rule preservation
# ------------------------------------------------------------------------------
echo "==> Case 2: Applying subnet-scoped rules and verifying unrelated rule preservation..."
# Add unrelated rule and port
echo 'rule family="ipv4" source address="10.99.0.1" port port="22" protocol="tcp" accept' > "${RICH_RULES_FILE}"
echo "22/tcp" > "${PORTS_FILE}"

bash "${FIREWALL_HELPER}" --apply --subnet 192.168.1.0/24 -y

# Verify unrelated rules preserved
if ! grep -q 'port="22"' "${RICH_RULES_FILE}"; then
    echo "FAIL: Unrelated rich rule was unexpectedly purged!" >&2
    exit 1
fi
if ! grep -q '22/tcp' "${PORTS_FILE}"; then
    echo "FAIL: Unrelated port was unexpectedly purged!" >&2
    exit 1
fi

# Verify newly applied AndroGrid rules exist
if ! grep -q 'source address="192.168.1.0/24"' "${RICH_RULES_FILE}"; then
    echo "FAIL: Scoped 192.168.1.0/24 rule was not added!" >&2
    exit 1
fi
echo "PASS: Scoped rules applied; unrelated rules preserved."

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
# Test 4: Reconcile subnet from A to B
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
# Verify unrelated rule still intact
if ! grep -q 'port="22"' "${RICH_RULES_FILE}"; then
    echo "FAIL: Unrelated rule removed during subnet migration!" >&2
    exit 1
fi
echo "PASS: Subnet migration successfully reconciled old rules and preserved unrelated rules."

# ------------------------------------------------------------------------------
# Test 5: Removal and absence verification
# ------------------------------------------------------------------------------
echo "==> Case 5: Removing AndroGrid rules..."
bash "${FIREWALL_HELPER}" --remove -y

# Verify AndroGrid rules are gone
if grep -E 'port=["'\'']?(50051|5353)["'\'']?' "${RICH_RULES_FILE}"; then
    echo "FAIL: Rich rules still contain 50051 or 5353 after remove!" >&2
    exit 1
fi
# Verify unrelated rule is STILL intact
if ! grep -q 'port="22"' "${RICH_RULES_FILE}"; then
    echo "FAIL: Unrelated rule removed during remove!" >&2
    exit 1
fi
echo "PASS: Removal cleared AndroGrid rules and preserved unrelated rule."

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

echo "=== All Firewall Lifecycle Verification Tests PASSED ==="
