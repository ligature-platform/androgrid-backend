#!/usr/bin/env bash
set -euo pipefail

# Hermetic test suite for deploy/setup-firewall.sh
# Verifies structured receipt ownership, pre-existing rule preservation,
# runtime/permanent firewalld scope isolation (no global reload), changed-zone
# reconciliation, failed-removal receipt retention and retry, query-error propagation,
# CIDR input validation, symlink rejection, and ufw/iptables policy audits.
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

RECEIPT_DIR_TEST="${MOCK_STATE}/firewall"
RECEIPT_FILE_TEST="${RECEIPT_DIR_TEST}/owned-rules.tsv"

# Isolated test entrypoint that sources the helper and binds state to TEST_TMP
# while executing the exact same safety validation contract (no env override in helper).
run_helper() {
    (
        # shellcheck source=../deploy/setup-firewall.sh
        source "${FIREWALL_HELPER}"
        RECEIPT_DIR="${RECEIPT_DIR_TEST}"
        RECEIPT_FILE="${RECEIPT_FILE_TEST}"
        LOCK_DIR="${RECEIPT_DIR_TEST}/.lock"
        main "$@"
    )
}

install_mocks() {
    cat << 'SYS_EOF' > "${MOCK_BIN}/systemctl"
#!/usr/bin/env bash
STATE_DIR="$(dirname "$0")/../state"
ACTIVE_MGR="$(cat "${STATE_DIR}/active_manager" 2>/dev/null || echo firewalld)"
if [ "$1" = "is-active" ] && [ "$3" = "$ACTIVE_MGR" ]; then
    exit 0
fi
exit 1
SYS_EOF
    chmod +x "${MOCK_BIN}/systemctl"

    cat << 'ID_EOF' > "${MOCK_BIN}/id"
#!/usr/bin/env bash
if [ "$1" = "-u" ]; then
    echo "0"
    exit 0
fi
exec /usr/bin/id "$@"
ID_EOF
    chmod +x "${MOCK_BIN}/id"

    cat << 'UFW_EOF' > "${MOCK_BIN}/ufw"
#!/usr/bin/env bash
STATE_DIR="$(dirname "$0")/../state"
ACTIVE_MGR="$(cat "${STATE_DIR}/active_manager" 2>/dev/null || echo firewalld)"
if [ "$ACTIVE_MGR" != "ufw" ]; then
    echo "Status: inactive"
    exit 0
fi
if [ "${1:-}" = "status" ]; then
    cat "${STATE_DIR}/ufw_status" 2>/dev/null || echo "Status: active"
    exit 0
fi
exit 0
UFW_EOF
    chmod +x "${MOCK_BIN}/ufw"

    cat << 'IPT_EOF' > "${MOCK_BIN}/iptables"
#!/usr/bin/env bash
set -euo pipefail
STATE_DIR="$(dirname "$0")/../state"
SPEC_FILE="${STATE_DIR}/iptables_spec"
[ -f "$SPEC_FILE" ] || echo "-P INPUT ACCEPT" > "$SPEC_FILE"

if [ "${1:-}" = "-S" ] && [ "${2:-}" = "INPUT" ]; then
    del_count="$(cat "${STATE_DIR}/iptables_delete_count" 2>/dev/null || echo 0)"
    if [ "${FAIL_IPTABLES_SPEC:-0}" = "1" ]; then
        exit 1
    fi
    if [ -n "${FAIL_IPTABLES_SPEC_AFTER_DELETES:-}" ] && [ "$del_count" -ge "${FAIL_IPTABLES_SPEC_AFTER_DELETES}" ]; then
        exit 1
    fi
    cat "$SPEC_FILE"
    exit 0
fi

# Format args into canonical -A INPUT ... line for -I INPUT 1 / -D INPUT
if [ "${1:-}" = "-I" ] && [ "${2:-}" = "INPUT" ]; then
    if [ "${FAIL_IPTABLES_ADD:-0}" = "1" ]; then
        exit 1
    fi
    shift 3 # drop -I INPUT 1
    line="-A INPUT"
    while [ "$#" -gt 0 ]; do
        if [ "$1" = "--comment" ] && [ "$#" -ge 2 ]; then
            line="${line} --comment \"${2}\""
            shift 2
        else
            line="${line} ${1}"
            shift
        fi
    done
    # Insert right after policy line (-P INPUT ...)
    policy="$(head -n 1 "$SPEC_FILE")"
    rest="$(tail -n +2 "$SPEC_FILE")"
    {
        printf "%s\n" "$policy"
        printf "%s\n" "$line"
        if [ -n "$rest" ]; then
            printf "%s\n" "$rest"
        fi
    } > "${SPEC_FILE}.tmp"
    mv "${SPEC_FILE}.tmp" "$SPEC_FILE"
    exit 0
fi

if [ "${1:-}" = "-D" ] && [ "${2:-}" = "INPUT" ]; then
    del_count="$(cat "${STATE_DIR}/iptables_delete_count" 2>/dev/null || echo 0)"
    echo $((del_count + 1)) > "${STATE_DIR}/iptables_delete_count"
    shift 2 # drop -D INPUT
    line="-A INPUT"
    while [ "$#" -gt 0 ]; do
        if [ "$1" = "--comment" ] && [ "$#" -ge 2 ]; then
            line="${line} --comment \"${2}\""
            shift 2
        else
            line="${line} ${1}"
            shift
        fi
    done
    # Match exact rule; return non-zero if absent (matching real iptables -D behavior)
    if ! grep -F -x -- "$line" "$SPEC_FILE" >/dev/null 2>&1; then
        echo "iptables: Bad rule (does a matching rule exist in that chain?)." >&2
        exit 1
    fi
    # Delete first matching occurrence
    awk -v target="$line" '!deleted && $0 == target { deleted=1; next } { print }' "$SPEC_FILE" > "${SPEC_FILE}.tmp"
    mv "${SPEC_FILE}.tmp" "$SPEC_FILE"
    exit 0
fi

exit 0
IPT_EOF
    chmod +x "${MOCK_BIN}/iptables"

    cat << 'FW_EOF' > "${MOCK_BIN}/firewall-cmd"
#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="$(dirname "$0")/../state"
SCOPE="runtime"
ZONE="$(cat "${STATE_DIR}/default_zone" 2>/dev/null || echo public)"
ACTION=""
VALUE=""

for arg in "$@"; do
    case "$arg" in
        --permanent) SCOPE="permanent" ;;
        --zone=*) ZONE="${arg#*=}" ;;
        --get-default-zone) ACTION="get-default-zone" ;;
        --reload) ACTION="reload" ;;
        --list-ports) ACTION="list-ports" ;;
        --list-rich-rules) ACTION="list-rich-rules" ;;
        --add-port=*) ACTION="add-port"; VALUE="${arg#*=}" ;;
        --remove-port=*) ACTION="remove-port"; VALUE="${arg#*=}" ;;
        --add-rich-rule=*) ACTION="add-rich-rule"; VALUE="${arg#*=}" ;;
        --remove-rich-rule=*) ACTION="remove-rich-rule"; VALUE="${arg#*=}" ;;
    esac
done

RICH_FILE="${STATE_DIR}/${ZONE}_${SCOPE}_rich"
PORTS_FILE="${STATE_DIR}/${ZONE}_${SCOPE}_ports"
touch "$RICH_FILE" "$PORTS_FILE"

case "$ACTION" in
    get-default-zone)
        cat "${STATE_DIR}/default_zone"
        exit 0
        ;;
    reload)
        count="$(cat "${STATE_DIR}/reload_count" 2>/dev/null || echo 0)"
        echo $((count + 1)) > "${STATE_DIR}/reload_count"
        # Simulate firewalld reload wiping runtime-only rules
        for z in public work; do
            cp -f "${STATE_DIR}/${z}_permanent_rich" "${STATE_DIR}/${z}_runtime_rich" 2>/dev/null || true
            cp -f "${STATE_DIR}/${z}_permanent_ports" "${STATE_DIR}/${z}_runtime_ports" 2>/dev/null || true
        done
        exit 0
        ;;
    list-rich-rules)
        rem_count="$(cat "${STATE_DIR}/remove_rich_count" 2>/dev/null || echo 0)"
        if [ "${FAIL_LIST_RICH:-0}" = "1" ]; then
            exit 1
        fi
        if [ -n "${FAIL_LIST_RICH_AFTER_REMOVES:-}" ] && [ "$rem_count" -ge "${FAIL_LIST_RICH_AFTER_REMOVES}" ]; then
            exit 1
        fi
        cat "$RICH_FILE"
        exit 0
        ;;
    list-ports)
        if [ "${FAIL_LIST_PORTS:-0}" = "1" ]; then
            exit 1
        fi
        cat "$PORTS_FILE"
        exit 0
        ;;
    add-rich-rule)
        if ! grep -F -x -- "$VALUE" "$RICH_FILE" >/dev/null 2>&1; then
            printf "%s\n" "$VALUE" >> "$RICH_FILE"
        fi
        exit 0
        ;;
    remove-rich-rule)
        rem_count="$(cat "${STATE_DIR}/remove_rich_count" 2>/dev/null || echo 0)"
        echo $((rem_count + 1)) > "${STATE_DIR}/remove_rich_count"
        if [ "${FAIL_REMOVE_RICH:-0}" = "1" ]; then
            exit 1
        fi
        if [ "${NOOP_REMOVE_RICH:-0}" = "1" ]; then
            exit 0
        fi
        grep -v -F -x -- "$VALUE" "$RICH_FILE" > "${RICH_FILE}.tmp" || true
        mv "${RICH_FILE}.tmp" "$RICH_FILE"
        exit 0
        ;;
    add-port)
        if ! grep -F -x -- "$VALUE" "$PORTS_FILE" >/dev/null 2>&1; then
            printf "%s\n" "$VALUE" >> "$PORTS_FILE"
        fi
        exit 0
        ;;
    remove-port)
        if [ "${FAIL_REMOVE_PORT:-0}" = "1" ]; then
            exit 1
        fi
        grep -v -F -x -- "$VALUE" "$PORTS_FILE" > "${PORTS_FILE}.tmp" || true
        mv "${PORTS_FILE}.tmp" "$PORTS_FILE"
        exit 0
        ;;
esac
exit 0
FW_EOF
    chmod +x "${MOCK_BIN}/firewall-cmd"
}

reset_state() {
    local mgr="${1:-firewalld}"
    rm -rf "${MOCK_STATE:?}"/*
    echo "$mgr" > "${MOCK_STATE}/active_manager"
    echo "public" > "${MOCK_STATE}/default_zone"
    echo "0" > "${MOCK_STATE}/reload_count"
    echo "0" > "${MOCK_STATE}/remove_rich_count"
    echo "0" > "${MOCK_STATE}/iptables_delete_count"
    echo "-P INPUT ACCEPT" > "${MOCK_STATE}/iptables_spec"
    touch "${MOCK_STATE}/public_runtime_rich" "${MOCK_STATE}/public_permanent_rich"
    touch "${MOCK_STATE}/public_runtime_ports" "${MOCK_STATE}/public_permanent_ports"
    touch "${MOCK_STATE}/work_runtime_rich" "${MOCK_STATE}/work_permanent_rich"
    touch "${MOCK_STATE}/work_runtime_ports" "${MOCK_STATE}/work_permanent_ports"
    unset FAIL_LIST_RICH FAIL_LIST_RICH_AFTER_REMOVES FAIL_LIST_PORTS FAIL_REMOVE_RICH NOOP_REMOVE_RICH FAIL_REMOVE_PORT FAIL_IPTABLES_ADD FAIL_IPTABLES_SPEC FAIL_IPTABLES_SPEC_AFTER_DELETES || true
}

install_mocks
export PATH="${MOCK_BIN}:${PATH}"

echo "=== Running Hardened Firewall Lifecycle Verification ==="

# ------------------------------------------------------------------------------
# Case 1: Fresh audit check reports missing rules
# ------------------------------------------------------------------------------
echo "==> Case 1: Clean state check reports missing rules..."
reset_state firewalld
set +e
run_helper --check >/dev/null
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "FAIL: Expected exit 2 on clean state, got $rc" >&2; exit 1; }
echo "PASS: Case 1"

# ------------------------------------------------------------------------------
# Case 2: Pre-existing identical rule, unrelated ACCEPT 50051/53530, runtime-only rule
# ------------------------------------------------------------------------------
echo "==> Case 2: Pre-existing unowned rules, unrelated ACCEPT 50051/53530, and runtime-only rule preservation..."
reset_state firewalld
PREEXISTING_50051='rule family="ipv4" source address="192.168.1.0/24" port port="50051" protocol="tcp" accept'
UNRELATED_ACCEPT_50051='rule family="ipv4" source address="10.77.0.5" port port="50051" protocol="tcp" accept'
UNRELATED_ACCEPT_53530='rule family="ipv4" source address="10.77.0.5" port port="53530" protocol="udp" accept'
UNRELATED_DROP_50051='rule family="ipv4" source address="10.88.0.1" port port="50051" protocol="tcp" drop'
RUNTIME_ONLY_8443='rule family="ipv4" source address="10.99.0.1" port port="8443" protocol="tcp" accept'

printf "%s\n%s\n%s\n%s\n%s\n" \
    "$PREEXISTING_50051" "$UNRELATED_ACCEPT_50051" "$UNRELATED_ACCEPT_53530" "$UNRELATED_DROP_50051" "$RUNTIME_ONLY_8443" \
    > "${MOCK_STATE}/public_runtime_rich"
printf "%s\n%s\n%s\n%s\n" \
    "$PREEXISTING_50051" "$UNRELATED_ACCEPT_50051" "$UNRELATED_ACCEPT_53530" "$UNRELATED_DROP_50051" \
    > "${MOCK_STATE}/public_permanent_rich"

run_helper --apply --subnet 192.168.1.0/24 -y >/dev/null

# Verify global --reload was NEVER called and runtime-only rule survived
[ "$(cat "${MOCK_STATE}/reload_count")" -eq 0 ] || { echo "FAIL: Global firewall-cmd --reload was called!" >&2; exit 1; }
grep -F -x -- "$RUNTIME_ONLY_8443" "${MOCK_STATE}/public_runtime_rich" >/dev/null || { echo "FAIL: Runtime-only rule lost!" >&2; exit 1; }

# Verify receipt has ONLY 2 entries (5353/udp runtime & permanent), NOT pre-existing 50051/tcp
RECEIPT_LINES="$(wc -l < "${RECEIPT_FILE_TEST}")"
[ "$RECEIPT_LINES" -eq 2 ] || { echo "FAIL: Expected 2 owned entries (pre-existing 50051 must not be claimed), got $RECEIPT_LINES" >&2; exit 1; }
if grep -q "50051" "${RECEIPT_FILE_TEST}"; then
    echo "FAIL: Pre-existing 50051 rule was wrongly claimed in receipt!" >&2
    exit 1
fi

# Remove owned rules and verify pre-existing + unrelated rules ALL survive
run_helper --remove -y >/dev/null
[ ! -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Receipt should be deleted after clean removal!" >&2; exit 1; }
for expected in "$PREEXISTING_50051" "$UNRELATED_ACCEPT_50051" "$UNRELATED_ACCEPT_53530" "$UNRELATED_DROP_50051" "$RUNTIME_ONLY_8443"; do
    grep -F -x -- "$expected" "${MOCK_STATE}/public_runtime_rich" >/dev/null || { echo "FAIL: Preserved rule missing after remove: $expected" >&2; exit 1; }
done
echo "PASS: Case 2"

# ------------------------------------------------------------------------------
# Case 3: No-receipt remove performs zero port sweep
# ------------------------------------------------------------------------------
echo "==> Case 3: No-receipt remove leaves all unowned rules untouched..."
reset_state firewalld
printf "%s\n%s\n" "$UNRELATED_ACCEPT_50051" "$UNRELATED_ACCEPT_53530" > "${MOCK_STATE}/public_runtime_rich"
printf "%s\n%s\n" "$UNRELATED_ACCEPT_50051" "$UNRELATED_ACCEPT_53530" > "${MOCK_STATE}/public_permanent_rich"
printf "50051/tcp\n5353/udp\n" > "${MOCK_STATE}/public_runtime_ports"
printf "50051/tcp\n5353/udp\n" > "${MOCK_STATE}/public_permanent_ports"

OUT="$(run_helper --remove -y)"
echo "$OUT" | grep -q "No owned firewall rules recorded" || { echo "FAIL: Missing no-receipt notice" >&2; exit 1; }
grep -F -x -- "$UNRELATED_ACCEPT_50051" "${MOCK_STATE}/public_permanent_rich" >/dev/null || { echo "FAIL: Unowned 50051 deleted without receipt!" >&2; exit 1; }
grep -F -x -- "$UNRELATED_ACCEPT_53530" "${MOCK_STATE}/public_permanent_rich" >/dev/null || { echo "FAIL: Unowned 53530 deleted without receipt!" >&2; exit 1; }
grep -F -x -- "50051/tcp" "${MOCK_STATE}/public_permanent_ports" >/dev/null || { echo "FAIL: Unowned port 50051/tcp deleted without receipt!" >&2; exit 1; }
echo "PASS: Case 3"

# ------------------------------------------------------------------------------
# Case 4: Subnet migration (A -> B) reconciles both runtime and permanent
# ------------------------------------------------------------------------------
echo "==> Case 4: Subnet migration A -> B across runtime and permanent scopes..."
reset_state firewalld
run_helper --apply --subnet 192.168.1.0/24 -y >/dev/null
run_helper --check --subnet 192.168.1.0/24 >/dev/null

run_helper --apply --subnet 10.0.0.0/24 -y >/dev/null
run_helper --check --subnet 10.0.0.0/24 >/dev/null

if grep -q "192.168.1.0/24" "${MOCK_STATE}/public_runtime_rich" "${MOCK_STATE}/public_permanent_rich" "${RECEIPT_FILE_TEST}"; then
    echo "FAIL: Old subnet 192.168.1.0/24 still present after migration!" >&2
    exit 1
fi
echo "PASS: Case 4"

# ------------------------------------------------------------------------------
# Case 5: Changed default zone does not strand previously owned rules
# ------------------------------------------------------------------------------
echo "==> Case 5: Changed default zone removes previously owned rules from stored zone..."
reset_state firewalld
run_helper --apply --subnet 10.0.0.0/24 -y >/dev/null
# Change default zone to 'work'
echo "work" > "${MOCK_STATE}/default_zone"
run_helper --remove -y >/dev/null

if grep -q "10.0.0.0/24" "${MOCK_STATE}/public_runtime_rich" "${MOCK_STATE}/public_permanent_rich"; then
    echo "FAIL: Previously owned rules in 'public' were stranded when default zone changed to 'work'!" >&2
    exit 1
fi
echo "PASS: Case 5"

# ------------------------------------------------------------------------------
# Case 6: Failed removal retains receipt entries; retry succeeds and clears receipt
# ------------------------------------------------------------------------------
echo "==> Case 6: Failed removal preserves receipt for retry..."
reset_state firewalld
run_helper --apply --subnet 10.0.0.0/24 -y >/dev/null

export NOOP_REMOVE_RICH=1
set +e
run_helper --remove -y >/dev/null 2>&1
rc=$?
set -e
unset NOOP_REMOVE_RICH

[ "$rc" -ne 0 ] || { echo "FAIL: Expected non-zero exit when rules remain after removal!" >&2; exit 1; }
[ -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Receipt was deleted despite failed removal!" >&2; exit 1; }
[ "$(wc -l < "${RECEIPT_FILE_TEST}")" -eq 4 ] || { echo "FAIL: Expected 4 retained receipt entries for retry!" >&2; exit 1; }

# Retry succeeds and clears receipt
run_helper --remove -y >/dev/null
[ ! -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Receipt should be cleared after successful retry!" >&2; exit 1; }
echo "PASS: Case 6"

# ------------------------------------------------------------------------------
# Case 7: Query failure propagation (baseline-pass -> fault-fail -> restored-pass)
# ------------------------------------------------------------------------------
echo "==> Case 7: Query failure propagation in --check and --remove post-observation..."
reset_state firewalld
run_helper --apply --subnet 10.0.0.0/24 -y >/dev/null
# Step 7a: Assert baseline --check PASSES
run_helper --check --subnet 10.0.0.0/24 >/dev/null

# Step 7b: Fail ONLY --list-rich-rules; assert --check fails with query-error diagnostic
export FAIL_LIST_RICH=1
set +e
ERR_CHECK="$(run_helper --check --subnet 10.0.0.0/24 2>&1)"
rc_check=$?
set -e
[ "$rc_check" -eq 1 ] || { echo "FAIL: Expected exit 1 on query failure during check, got $rc_check" >&2; exit 1; }
echo "$ERR_CHECK" | grep -q "Failed to query firewalld" || { echo "FAIL: Missing query error diagnostic on check: $ERR_CHECK" >&2; exit 1; }

# Step 7c: Fail --list-rich-rules ONLY on post-removal observation (pre-query & delete succeed first)
unset FAIL_LIST_RICH
echo "0" > "${MOCK_STATE}/remove_rich_count"
export FAIL_LIST_RICH_AFTER_REMOVES=1
set +e
ERR_REMOVE="$(run_helper --remove -y 2>&1)"
rc_remove=$?
set -e
unset FAIL_LIST_RICH_AFTER_REMOVES

[ "$rc_remove" -ne 0 ] || { echo "FAIL: Expected non-zero exit on post-delete query failure during remove!" >&2; exit 1; }
[ "$(cat "${MOCK_STATE}/remove_rich_count")" -ge 1 ] || { echo "FAIL: Expected at least one delete before post-delete query failure!" >&2; exit 1; }
echo "$ERR_REMOVE" | grep -q "Post-removal verification aborted due to firewall query error" || { echo "FAIL: Missing post-removal query error diagnostic: $ERR_REMOVE" >&2; exit 1; }
if echo "$ERR_REMOVE" | grep -q "verified removed"; then
    echo "FAIL: Printed 'verified removed' despite query failure!" >&2
    exit 1
fi
[ -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Receipt lost after post-removal query failure!" >&2; exit 1; }

# Step 7d: Restore mock and verify clean retry + baseline pass
run_helper --remove -y >/dev/null
run_helper --apply --subnet 10.0.0.0/24 -y >/dev/null
run_helper --check --subnet 10.0.0.0/24 >/dev/null
echo "PASS: Case 7"

# ------------------------------------------------------------------------------
# Case 8: Input CIDR validation and symlink receipt protection
# ------------------------------------------------------------------------------
echo "==> Case 8: Invalid --subnet rejection and symlink receipt rejection..."
reset_state firewalld
for bad_cidr in "192.168.1.0/24; id" "999.1.1.0/24" "192.168.1.0/33" "not-a-cidr" "192.168.01.0/24"; do
    set +e
    run_helper --check --subnet "$bad_cidr" >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo "FAIL: Accepted invalid subnet '$bad_cidr'!" >&2; exit 1; }
done

mkdir -p "${RECEIPT_DIR_TEST}"
touch "${TEST_TMP}/outside_target"
ln -s "${TEST_TMP}/outside_target" "${RECEIPT_FILE_TEST}"
set +e
ERR_SYM="$(run_helper --apply --subnet 10.0.0.0/24 -y 2>&1)"
rc_sym=$?
set -e
[ "$rc_sym" -ne 0 ] || { echo "FAIL: Accepted symlinked receipt file!" >&2; exit 1; }
echo "$ERR_SYM" | grep -q "symlinked receipt file" || { echo "FAIL: Missing symlink rejection message: $ERR_SYM" >&2; exit 1; }
echo "PASS: Case 8"

# ------------------------------------------------------------------------------
# Case 9: UFW audit requires ALLOW IN and exact source
# ------------------------------------------------------------------------------
echo "==> Case 9: UFW audit negative (DENY IN) and positive (ALLOW IN) verification..."
reset_state ufw
cat << 'EOF' > "${MOCK_STATE}/ufw_status"
Status: active
50051/tcp                  DENY IN     192.168.1.0/24             # AndroGrid Control Plane gRPC
5353/udp                   ALLOW IN    192.168.1.0/24             # AndroGrid mDNS Responder
EOF
set +e
run_helper --check --subnet 192.168.1.0/24 >/dev/null
rc_ufw_bad=$?
set -e
[ "$rc_ufw_bad" -eq 2 ] || { echo "FAIL: UFW audit accepted DENY IN rule!" >&2; exit 1; }

cat << 'EOF' > "${MOCK_STATE}/ufw_status"
Status: active
50051/tcp                  ALLOW IN    192.168.1.0/24             # AndroGrid Control Plane gRPC
5353/udp                   ALLOW IN    192.168.1.0/24             # AndroGrid mDNS Responder
EOF
run_helper --check --subnet 192.168.1.0/24 >/dev/null
echo "PASS: Case 9"

# ------------------------------------------------------------------------------
# Case 10: iptables audit inspects -S INPUT tokens, ACCEPT target, and drop ordering
# ------------------------------------------------------------------------------
echo "==> Case 10: iptables -S INPUT negative (DROP target / after terminal DROP) and positive verification..."
reset_state iptables
# Negative 1: Wrong target (DROP instead of ACCEPT)
cat << 'EOF' > "${MOCK_STATE}/iptables_spec"
-P INPUT DROP
-A INPUT -s 192.168.1.0/24 -p tcp -m tcp --dport 50051 -m comment --comment "AndroGrid Control Plane gRPC" -j DROP
-A INPUT -s 192.168.1.0/24 -p udp -m udp --dport 5353 -m comment --comment "AndroGrid mDNS Responder" -j ACCEPT
EOF
set +e
run_helper --check --subnet 192.168.1.0/24 >/dev/null
rc_ipt_drop=$?
set -e
[ "$rc_ipt_drop" -eq 2 ] || { echo "FAIL: iptables audit accepted -j DROP rule!" >&2; exit 1; }

# Negative 2: ACCEPT placed AFTER unconditional terminal -A INPUT -j DROP
cat << 'EOF' > "${MOCK_STATE}/iptables_spec"
-P INPUT ACCEPT
-A INPUT -j DROP
-A INPUT -s 192.168.1.0/24 -p tcp -m tcp --dport 50051 -m comment --comment "AndroGrid Control Plane gRPC" -j ACCEPT
-A INPUT -s 192.168.1.0/24 -p udp -m udp --dport 5353 -m comment --comment "AndroGrid mDNS Responder" -j ACCEPT
EOF
set +e
run_helper --check --subnet 192.168.1.0/24 >/dev/null
rc_ipt_order=$?
set -e
[ "$rc_ipt_order" -eq 2 ] || { echo "FAIL: iptables audit accepted ACCEPT shadowed by terminal DROP!" >&2; exit 1; }

# Positive: ACCEPT rules placed BEFORE terminal DROP
cat << 'EOF' > "${MOCK_STATE}/iptables_spec"
-P INPUT ACCEPT
-A INPUT -s 192.168.1.0/24 -p tcp -m tcp --dport 50051 -m comment --comment "AndroGrid Control Plane gRPC" -j ACCEPT
-A INPUT -s 192.168.1.0/24 -p udp -m udp --dport 5353 -m comment --comment "AndroGrid mDNS Responder" -j ACCEPT
-A INPUT -j DROP
EOF
run_helper --check --subnet 192.168.1.0/24 >/dev/null
echo "PASS: Case 10"

# ------------------------------------------------------------------------------
# Case 11 (R01): Migration query error on first obsolete rule preserves complete 8-entry receipt
# ------------------------------------------------------------------------------
echo "==> Case 11 (R01): Migration query failure preserves all old and new ownership records..."
reset_state firewalld
UNRELATED_SSH='rule family="ipv4" source address="10.99.0.1" port port="22" protocol="tcp" accept'
printf "%s\n" "$UNRELATED_SSH" > "${MOCK_STATE}/public_runtime_rich"
printf "%s\n" "$UNRELATED_SSH" > "${MOCK_STATE}/public_permanent_rich"

# Apply subnet A (4 entries: runtime + permanent for 50051 & 5353)
run_helper --apply --subnet 192.168.1.0/24 -y >/dev/null
[ "$(wc -l < "${RECEIPT_FILE_TEST}")" -eq 4 ] || { echo "FAIL: Expected 4 entries for subnet A" >&2; exit 1; }

# Migrate to subnet B; let Step 1 adds + pre-delete query succeed, fail post-delete query on first obsolete A rule
echo "0" > "${MOCK_STATE}/remove_rich_count"
export FAIL_LIST_RICH_AFTER_REMOVES=1
set +e
ERR_MIG="$(run_helper --apply --subnet 10.0.0.0/24 -y 2>&1)"
rc_mig=$?
set -e
unset FAIL_LIST_RICH_AFTER_REMOVES

[ "$rc_mig" -ne 0 ] || { echo "FAIL: Expected non-zero exit on migration post-delete query failure!" >&2; exit 1; }
echo "$ERR_MIG" | grep -q "complete receipt preserved" || { echo "FAIL: Missing complete-receipt diagnostic: $ERR_MIG" >&2; exit 1; }
# Receipt must retain all 8 entries (4 old A + 4 newly created B)
[ "$(wc -l < "${RECEIPT_FILE_TEST}")" -eq 8 ] || { echo "FAIL: Receipt truncated! Expected 8 entries, got $(wc -l < "${RECEIPT_FILE_TEST}")" >&2; exit 1; }
[ "$(grep -c "192.168.1.0/24" "${RECEIPT_FILE_TEST}")" -eq 4 ] || { echo "FAIL: Missing old subnet A entries in preserved receipt!" >&2; exit 1; }
[ "$(grep -c "10.0.0.0/24" "${RECEIPT_FILE_TEST}")" -eq 4 ] || { echo "FAIL: Missing new subnet B entries in preserved receipt!" >&2; exit 1; }

# Restore queries, retry apply B -> reconciles all A entries (including the already-deleted first one), keeps all 4 B entries
run_helper --apply --subnet 10.0.0.0/24 -y >/dev/null
[ "$(wc -l < "${RECEIPT_FILE_TEST}")" -eq 4 ] || { echo "FAIL: Expected 4 B entries after retry reconciliation!" >&2; exit 1; }
if grep -q "192.168.1.0/24" "${MOCK_STATE}/public_runtime_rich" "${MOCK_STATE}/public_permanent_rich" "${RECEIPT_FILE_TEST}"; then
    echo "FAIL: Obsolete subnet A remained after retry!" >&2
    exit 1
fi
run_helper --check --subnet 10.0.0.0/24 >/dev/null

# Remove clears all 4 owned B rules and preserves unrelated SSH rule
run_helper --remove -y >/dev/null
[ ! -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Receipt should be cleared after final remove!" >&2; exit 1; }
grep -F -x -- "$UNRELATED_SSH" "${MOCK_STATE}/public_runtime_rich" >/dev/null || { echo "FAIL: Unrelated rule lost!" >&2; exit 1; }
grep -F -x -- "$UNRELATED_SSH" "${MOCK_STATE}/public_permanent_rich" >/dev/null || { echo "FAIL: Unrelated permanent rule lost!" >&2; exit 1; }
echo "PASS: Case 11"

# ------------------------------------------------------------------------------
# Case 12 (R02): Already-absent stale receipt entry clears cleanly on stateful iptables
# ------------------------------------------------------------------------------
echo "==> Case 12 (R02): Stale receipt for already-absent iptables rule clears without failing delete..."
reset_state iptables
mkdir -p "${RECEIPT_DIR_TEST}"
printf "iptables\tactive\t-\tiptables-accept\t10.0.0.0/24\ttcp\t50051\tgrpc\n" > "${RECEIPT_FILE_TEST}"
run_helper --remove -y >/dev/null
[ ! -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Stale receipt was not cleared!" >&2; exit 1; }
[ "$(cat "${MOCK_STATE}/iptables_delete_count")" -eq 0 ] || { echo "FAIL: Should not invoke iptables -D for already-absent rule!" >&2; exit 1; }
echo "PASS: Case 12"

# ------------------------------------------------------------------------------
# Case 13 (R02): Stateful iptables delete succeeds + post-delete query fails once -> retry clears absent entry
# ------------------------------------------------------------------------------
echo "==> Case 13 (R02): Stateful iptables post-delete query failure retained then cleared on retry..."
reset_state iptables
run_helper --apply --subnet 10.0.0.0/24 -y >/dev/null
[ "$(wc -l < "${RECEIPT_FILE_TEST}")" -eq 2 ] || { echo "FAIL: Expected 2 iptables receipt entries!" >&2; exit 1; }

echo "0" > "${MOCK_STATE}/iptables_delete_count"
export FAIL_IPTABLES_SPEC_AFTER_DELETES=1
set +e
ERR_IPT="$(run_helper --remove -y 2>&1)"
rc_ipt=$?
set -e
unset FAIL_IPTABLES_SPEC_AFTER_DELETES

[ "$rc_ipt" -ne 0 ] || { echo "FAIL: Expected non-zero exit on iptables post-delete query failure!" >&2; exit 1; }
[ "$(cat "${MOCK_STATE}/iptables_delete_count")" -eq 1 ] || { echo "FAIL: Expected exactly 1 delete before query failure!" >&2; exit 1; }
if echo "$ERR_IPT" | grep -q "verified removed"; then
    echo "FAIL: Printed 'verified removed' despite iptables query failure!" >&2
    exit 1
fi
[ -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Receipt lost after iptables query failure!" >&2; exit 1; }

# Retry: first rule is now physically absent (would fail iptables -D if called blindly), second rule deleted cleanly
run_helper --remove -y >/dev/null
[ ! -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Receipt not cleared on retry!" >&2; exit 1; }
echo "PASS: Case 13"

# ------------------------------------------------------------------------------
# Case 14 (R02): Creation intent persisted + add fails -> later remove clears stale intent
# ------------------------------------------------------------------------------
echo "==> Case 14 (R02): Failed add leaves recoverable intent; later remove clears confirmed-absent intent..."
reset_state iptables
export FAIL_IPTABLES_ADD=1
set +e
run_helper --apply --subnet 10.0.0.0/24 -y >/dev/null 2>&1
rc_add_fail=$?
set -e
unset FAIL_IPTABLES_ADD

[ "$rc_add_fail" -ne 0 ] || { echo "FAIL: Expected non-zero exit on iptables add failure!" >&2; exit 1; }
[ -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Expected persisted creation intent in receipt!" >&2; exit 1; }

# Later remove confirms physical absence and clears the stale creation intent
run_helper --remove -y >/dev/null
[ ! -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Stale creation intent not cleared by remove!" >&2; exit 1; }
echo "PASS: Case 14"

# ------------------------------------------------------------------------------
# Case 15 (R02): Shadowed physical iptables rule is physically present but fails policy audit
# ------------------------------------------------------------------------------
echo "==> Case 15 (R02): Shadowed iptables rule behind terminal DROP is physically present, fails policy audit, not claimed..."
reset_state iptables
cat << 'EOF' > "${MOCK_STATE}/iptables_spec"
-P INPUT ACCEPT
-A INPUT -j DROP
-A INPUT -s 192.168.1.0/24 -p tcp --dport 50051 -m comment --comment "AndroGrid Control Plane gRPC" -j ACCEPT
EOF

# Direct physical presence check must return 0 (present)
(
    # shellcheck source=../deploy/setup-firewall.sh
    source "${FIREWALL_HELPER}"
    rec="$(printf "iptables\tactive\t-\tiptables-accept\t192.168.1.0/24\ttcp\t50051\tgrpc")"
    fw_object_exists_checked "$rec"
) || { echo "FAIL: Physical query treated shadowed iptables rule as absent!" >&2; exit 1; }

# Effective policy audit must FAIL (exit 2)
set +e
run_helper --check --subnet 192.168.1.0/24 >/dev/null
rc_shadow_check=$?
set -e
[ "$rc_shadow_check" -eq 2 ] || { echo "FAIL: Effective policy audit passed despite terminal DROP shadowing!" >&2; exit 1; }

# Apply must NOT claim the pre-existing shadowed 50051 rule in the receipt (post-apply audit fails because shadowed)
set +e
run_helper --apply --subnet 192.168.1.0/24 -y >/dev/null 2>&1
rc_shadow_apply=$?
set -e
[ "$rc_shadow_apply" -ne 0 ] || { echo "FAIL: Post-apply audit should fail when pre-existing 50051 is shadowed!" >&2; exit 1; }
if [ -f "${RECEIPT_FILE_TEST}" ] && grep -q "50051" "${RECEIPT_FILE_TEST}"; then
    echo "FAIL: Apply claimed ownership of pre-existing shadowed 50051 rule!" >&2
    exit 1
fi
echo "PASS: Case 15"

# ------------------------------------------------------------------------------
# Case 16 (R02): Pre-mutation query failure returns non-zero, retains receipt, performs zero deletes
# ------------------------------------------------------------------------------
echo "==> Case 16 (R02): Pre-mutation query failure retains receipt and performs zero delete calls..."
reset_state firewalld
run_helper --apply --subnet 10.0.0.0/24 -y >/dev/null
echo "0" > "${MOCK_STATE}/remove_rich_count"

export FAIL_LIST_RICH=1
set +e
ERR_PRE="$(run_helper --remove -y 2>&1)"
rc_pre=$?
set -e
unset FAIL_LIST_RICH

[ "$rc_pre" -ne 0 ] || { echo "FAIL: Expected non-zero exit on pre-mutation query failure!" >&2; exit 1; }
[ "$(cat "${MOCK_STATE}/remove_rich_count")" -eq 0 ] || { echo "FAIL: Delete was invoked despite pre-mutation query failure!" >&2; exit 1; }
if echo "$ERR_PRE" | grep -q "verified removed"; then
    echo "FAIL: Printed 'verified removed' despite pre-mutation query failure!" >&2
    exit 1
fi
[ -f "${RECEIPT_FILE_TEST}" ] || { echo "FAIL: Receipt lost on pre-mutation query failure!" >&2; exit 1; }
[ "$(wc -l < "${RECEIPT_FILE_TEST}")" -eq 4 ] || { echo "FAIL: Expected all 4 receipt entries retained!" >&2; exit 1; }
echo "PASS: Case 16"

echo "=== All 16 Hardened Firewall Lifecycle Verification Tests PASSED ==="
