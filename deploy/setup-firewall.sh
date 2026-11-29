#!/usr/bin/env bash
#
# Canonical Turnkey Inbound Firewall Helper for AndroGrid Orchestrator (Linux).
#
# Detects active firewall tooling (ufw, firewalld, nftables, or iptables),
# previews rule mutations, requires explicit consent, and configures ingress
# for control plane gRPC (50051 TCP) and mDNS discovery (5353 UDP).
# Web UI (8080) remains host-local loopback by default; use Caddy for TLS LAN proxy.
#
# Ownership & Recovery Contract:
# - Uses fixed root-owned receipt storage (/var/lib/androgrid/firewall/owned-rules.tsv)
#   with structured TSV fields (no shell eval, no env-configurable production path).
# - Never claims pre-existing operator rules as owned.
# - Never performs port-based sweeps when no receipt exists.
# - Reconciles firewalld runtime and permanent scopes independently without global reload.
# - Preserves receipt entries until exact object absence is verified.
#
# Traces to: [REQ-OP-001], [INV-001], [INV-002], [NFR-SEC-001], Gate L-02

set -euo pipefail

RECEIPT_DIR="/var/lib/androgrid/firewall"
RECEIPT_FILE="${RECEIPT_DIR}/owned-rules.tsv"
LOCK_DIR="${RECEIPT_DIR}/.lock"
LOCK_HELD=0

die() {
    echo "Error: $*" >&2
    exit 1
}

cleanup_lock() {
    if [ "${LOCK_HELD:-0}" -eq 1 ] && [ -d "${LOCK_DIR}" ]; then
        rmdir "${LOCK_DIR}" 2>/dev/null || true
        LOCK_HELD=0
    fi
}

validate_ipv4_cidr() {
    local cidr="$1"
    if [[ ! "$cidr" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]]; then
        return 1
    fi
    local o1="${BASH_REMATCH[1]}"
    local o2="${BASH_REMATCH[2]}"
    local o3="${BASH_REMATCH[3]}"
    local o4="${BASH_REMATCH[4]}"
    local prefix="${BASH_REMATCH[5]}"

    local octet
    for octet in "$o1" "$o2" "$o3" "$o4"; do
        if [[ "$octet" =~ ^0[0-9]+$ ]]; then
            return 1
        fi
        if [ "$octet" -gt 255 ]; then
            return 1
        fi
    done
    if [[ "$prefix" =~ ^0[0-9]+$ ]] || [ "$prefix" -gt 32 ]; then
        return 1
    fi
    return 0
}

validate_receipt_storage() {
    if [ -L "$RECEIPT_DIR" ]; then
        die "Refusing to use symlinked receipt directory: $RECEIPT_DIR"
    fi
    if [ -e "$RECEIPT_DIR" ] && [ ! -d "$RECEIPT_DIR" ]; then
        die "Receipt directory path is not a directory: $RECEIPT_DIR"
    fi
    if [ ! -d "$RECEIPT_DIR" ]; then
        (umask 077 && mkdir -p -m 0700 "$RECEIPT_DIR") || die "Failed to create receipt directory: $RECEIPT_DIR"
    fi
    if [ -L "$RECEIPT_FILE" ]; then
        die "Refusing to use symlinked receipt file: $RECEIPT_FILE"
    fi
    if [ -e "$RECEIPT_FILE" ] && [ ! -f "$RECEIPT_FILE" ]; then
        die "Receipt path is not a regular file: $RECEIPT_FILE"
    fi

    # Enforce strict ownership and non-group/world-writable permissions on Linux
    if [ "$(uname -s 2>/dev/null || echo unknown)" = "Linux" ]; then
        local current_uid dir_uid dir_mode
        current_uid="${EUID:-$(id -u)}"
        dir_uid="$(stat -c '%u' "$RECEIPT_DIR" 2>/dev/null || echo "")"
        dir_mode="$(stat -c '%a' "$RECEIPT_DIR" 2>/dev/null || echo "")"
        if [ -n "$dir_uid" ] && [ "$dir_uid" != "$current_uid" ]; then
            die "Receipt directory $RECEIPT_DIR is not owned by uid $current_uid (found uid $dir_uid)"
        fi
        if [ -n "$dir_mode" ] && [ "$(( 8#$dir_mode & 0022 ))" -ne 0 ]; then
            die "Receipt directory $RECEIPT_DIR has unsafe group/world write permissions ($dir_mode)"
        fi
        if [ -f "$RECEIPT_FILE" ]; then
            local file_uid file_mode
            file_uid="$(stat -c '%u' "$RECEIPT_FILE" 2>/dev/null || echo "")"
            file_mode="$(stat -c '%a' "$RECEIPT_FILE" 2>/dev/null || echo "")"
            if [ -n "$file_uid" ] && [ "$file_uid" != "$current_uid" ]; then
                die "Receipt file $RECEIPT_FILE is not owned by uid $current_uid (found uid $file_uid)"
            fi
            if [ -n "$file_mode" ] && [ "$(( 8#$file_mode & 0022 ))" -ne 0 ]; then
                die "Receipt file $RECEIPT_FILE has unsafe group/world write permissions ($file_mode)"
            fi
        fi
    fi
}

acquire_lock() {
    validate_receipt_storage
    local attempts=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 50 ]; then
            die "Timed out waiting for firewall helper lock at $LOCK_DIR"
        fi
        sleep 0.1
    done
    LOCK_HELD=1
    trap cleanup_lock EXIT
}

tag_to_comment() {
    case "$1" in
        grpc) echo "AndroGrid Control Plane gRPC" ;;
        mdns) echo "AndroGrid mDNS Responder" ;;
        *) die "Unknown rule tag: $1" ;;
    esac
}

validate_receipt_record() {
    local rec="$1"
    local mgr scope zone kind src proto port tag extra
    IFS=$'\t' read -r mgr scope zone kind src proto port tag extra <<< "$rec"
    if [ -n "${extra:-}" ]; then
        return 1
    fi
    case "$mgr" in
        firewalld|ufw|iptables) ;;
        *) return 1 ;;
    esac
    case "$scope" in
        runtime|permanent|active) ;;
        *) return 1 ;;
    esac
    if [[ ! "$zone" =~ ^(-|[A-Za-z0-9_.-]+)$ ]]; then
        return 1
    fi
    case "$kind" in
        rich-rule|port|ufw-allow|iptables-accept) ;;
        *) return 1 ;;
    esac
    if [ "$src" != "-" ]; then
        validate_ipv4_cidr "$src" || return 1
    fi
    case "$proto" in
        tcp|udp) ;;
        *) return 1 ;;
    esac
    case "$port" in
        50051|5353) ;;
        *) return 1 ;;
    esac
    case "$tag" in
        grpc|mdns) ;;
        *) return 1 ;;
    esac
    return 0
}

write_receipt_atomic() {
    validate_receipt_storage
    if [ "$#" -eq 0 ]; then
        rm -f "$RECEIPT_FILE"
        return 0
    fi
    local tmp_file
    tmp_file="$(umask 077 && mktemp "${RECEIPT_DIR}/owned-rules.tsv.tmp.XXXXXX")" || die "Failed to create temporary receipt file"
    chmod 0600 "$tmp_file" 2>/dev/null || true
    local rec
    for rec in "$@"; do
        validate_receipt_record "$rec" || { rm -f "$tmp_file"; die "Refusing to persist invalid receipt record: $rec"; }
        printf "%s\n" "$rec" >> "$tmp_file"
    done
    mv -f "$tmp_file" "$RECEIPT_FILE" || { rm -f "$tmp_file"; die "Failed to atomically replace receipt file: $RECEIPT_FILE"; }
}

detect_manager() {
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        echo "ufw"
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        echo "firewalld"
    elif command -v nft >/dev/null 2>&1 && systemctl is-active --quiet nftables 2>/dev/null; then
        echo "nftables"
    elif command -v iptables >/dev/null 2>&1; then
        echo "iptables"
    else
        echo "none"
    fi
}

fw_read_zone() {
    local zone
    if ! zone="$(firewall-cmd --get-default-zone 2>/dev/null)"; then
        echo "Error: Failed to query firewalld default zone" >&2
        return 1
    fi
    [ -n "$zone" ] || zone="public"
    echo "$zone"
}

fw_read_rich_rules() {
    local scope="$1"
    local zone="$2"
    local args=()
    if [ "$scope" = "permanent" ]; then
        args+=(--permanent)
    fi
    args+=(--zone="$zone" --list-rich-rules)
    local out
    if ! out="$(firewall-cmd "${args[@]}" 2>/dev/null)"; then
        echo "Error: Failed to query firewalld ${scope} rich rules for zone ${zone}" >&2
        return 1
    fi
    printf "%s" "$out"
}

fw_read_ports() {
    local scope="$1"
    local zone="$2"
    local args=()
    if [ "$scope" = "permanent" ]; then
        args+=(--permanent)
    fi
    args+=(--zone="$zone" --list-ports)
    local out
    if ! out="$(firewall-cmd "${args[@]}" 2>/dev/null)"; then
        echo "Error: Failed to query firewalld ${scope} ports for zone ${zone}" >&2
        return 1
    fi
    printf "%s" "$out"
}

ufw_read_status() {
    local out
    if ! out="$(ufw status verbose 2>/dev/null)"; then
        echo "Error: Failed to query ufw status" >&2
        return 1
    fi
    printf "%s" "$out"
}

iptables_read_spec() {
    local out
    if ! out="$(iptables -S INPUT 2>/dev/null)"; then
        echo "Error: Failed to query iptables INPUT specification" >&2
        return 1
    fi
    printf "%s" "$out"
}

format_firewalld_rich_rule() {
    local src="$1"
    local proto="$2"
    local port="$3"
    printf 'rule family="ipv4" source address="%s" port port="%s" protocol="%s" accept' "$src" "$port" "$proto"
}

iptables_line_matches_record() {
    local line="$1"
    local src="$2"
    local proto="$3"
    local port="$4"
    local comment="$5"

    if [[ "$line" != "-A INPUT "* ]]; then
        return 1
    fi
    if [[ ! "$line" =~ [[:space:]]-j[[:space:]]ACCEPT([[:space:]]|$) ]]; then
        return 1
    fi
    if [[ ! "$line" =~ [[:space:]]-p[[:space:]]${proto}([[:space:]]|$) ]]; then
        return 1
    fi
    if [[ ! "$line" =~ [[:space:]]--dport[[:space:]]${port}([[:space:]]|$) ]]; then
        return 1
    fi
    if [[ "$line" != *" --comment \"${comment}\" "* ]] && [[ "$line" != *" --comment \"${comment}\"" ]]; then
        return 1
    fi
    if [ "$src" != "-" ]; then
        if [[ ! "$line" =~ [[:space:]]-s[[:space:]]${src}([[:space:]]|$) ]]; then
            return 1
        fi
    else
        if [[ "$line" == *" -s "* ]]; then
            return 1
        fi
    fi
    return 0
}

# Physical object query (independent of policy ordering).
# Returns:
#   0 = exact object physically exists
#   1 = exact object confirmed physically absent
#   2 = firewall query failed or state unknown
fw_object_exists_checked() {
    local rec="$1"
    local mgr scope zone kind src proto port tag
    IFS=$'\t' read -r mgr scope zone kind src proto port tag <<< "$rec"

    case "$mgr" in
        firewalld)
            if [ "$kind" = "rich-rule" ]; then
                local rich expected
                if ! rich="$(fw_read_rich_rules "$scope" "$zone")"; then
                    return 2
                fi
                expected="$(format_firewalld_rich_rule "$src" "$proto" "$port")"
                if printf "%s\n" "$rich" | grep -F -x -- "$expected" >/dev/null 2>&1; then
                    return 0
                fi
                return 1
            elif [ "$kind" = "port" ]; then
                local ports
                if ! ports="$(fw_read_ports "$scope" "$zone")"; then
                    return 2
                fi
                if printf "%s\n" "$ports" | grep -q -E "(^|[[:space:]])${port}/${proto}([[:space:]]|$)"; then
                    return 0
                fi
                return 1
            fi
            return 2
            ;;
        ufw)
            local status
            if ! status="$(ufw_read_status)"; then
                return 2
            fi
            if printf "%s\n" "$status" | grep -qi "Status: inactive"; then
                echo "Error: ufw is inactive; cannot establish physical rule presence" >&2
                return 2
            fi
            if [ "$src" != "-" ]; then
                if printf "%s\n" "$status" | grep -E "(^|[[:space:]])${port}/${proto}[[:space:]]+ALLOW[[:space:]]+IN[[:space:]]+${src}([[:space:]]|$)" >/dev/null 2>&1; then
                    return 0
                fi
            else
                if printf "%s\n" "$status" | grep -E "(^|[[:space:]])${port}/${proto}[[:space:]]+ALLOW[[:space:]]+IN[[:space:]]+Anywhere([[:space:]]|$)" >/dev/null 2>&1; then
                    return 0
                fi
            fi
            return 1
            ;;
        iptables)
            local spec comment line
            if ! spec="$(iptables_read_spec)"; then
                return 2
            fi
            comment="$(tag_to_comment "$tag")"
            while IFS= read -r line; do
                if iptables_line_matches_record "$line" "$src" "$proto" "$port" "$comment"; then
                    return 0
                fi
            done <<< "$spec"
            return 1
            ;;
        *)
            return 2
            ;;
    esac
}

# Effective policy query (includes chain ordering for iptables and active check for ufw).
# Returns:
#   0 = effective desired policy satisfied
#   1 = desired policy missing or shadowed
#   2 = firewall query failed
fw_policy_effective_checked() {
    local rec="$1"
    local mgr scope zone kind src proto port tag
    IFS=$'\t' read -r mgr scope zone kind src proto port tag <<< "$rec"

    case "$mgr" in
        firewalld)
            fw_object_exists_checked "$rec"
            return $?
            ;;
        ufw)
            local status
            if ! status="$(ufw_read_status)"; then
                return 2
            fi
            if printf "%s\n" "$status" | grep -qi "Status: inactive"; then
                return 1
            fi
            fw_object_exists_checked "$rec"
            return $?
            ;;
        iptables)
            local spec comment
            if ! spec="$(iptables_read_spec)"; then
                return 2
            fi
            comment="$(tag_to_comment "$tag")"
            local line_num=0
            local match_line=0
            local first_drop_line=0
            local line
            while IFS= read -r line; do
                line_num=$((line_num + 1))
                if [ "$first_drop_line" -eq 0 ]; then
                    if [[ "$line" =~ ^-A[[:space:]]+INPUT[[:space:]]+-j[[:space:]]+(DROP|REJECT)$ ]]; then
                        first_drop_line="$line_num"
                    fi
                fi
                if [ "$match_line" -eq 0 ] && iptables_line_matches_record "$line" "$src" "$proto" "$port" "$comment"; then
                    match_line="$line_num"
                fi
            done <<< "$spec"

            if [ "$match_line" -gt 0 ]; then
                if [ "$first_drop_line" -eq 0 ] || [ "$match_line" -lt "$first_drop_line" ]; then
                    return 0
                fi
            fi
            return 1
            ;;
        *)
            return 2
            ;;
    esac
}

# Shared owned-object removal helper.
# Returns:
#   0 = confirmed physically absent
#   1 = removal did not achieve physical absence
#   2 = physical state cannot be established (query error)
ensure_owned_absent() {
    local rec="$1"
    local state=0
    fw_object_exists_checked "$rec" || state=$?

    case "$state" in
        1) return 0 ;;  # Already physically absent after a successful query.
        2) return 2 ;;  # Unknown: preserve the receipt and do not mutate.
        0) ;;
        *) return 2 ;;
    esac

    local mutation_rc=0
    fw_remove_record "$rec" || mutation_rc=$?

    # A concurrent deletion or a command's non-zero response is not a
    # reason to skip the definitive physical-state observation.
    state=0
    fw_object_exists_checked "$rec" || state=$?
    case "$state" in
        1) return 0 ;;
        2) return 2 ;;
        0)
            [ "$mutation_rc" -eq 0 ] ||
                echo "Error: Removal command failed for owned rule: $rec" >&2
            return 1
            ;;
        *) return 2 ;;
    esac
}

fw_add_record() {
    local rec="$1"
    local mgr scope zone kind src proto port tag
    IFS=$'\t' read -r mgr scope zone kind src proto port tag <<< "$rec"

    case "$mgr" in
        firewalld)
            local args=()
            if [ "$scope" = "permanent" ]; then
                args+=(--permanent)
            fi
            args+=(--zone="$zone")
            if [ "$kind" = "rich-rule" ]; then
                local rule
                rule="$(format_firewalld_rich_rule "$src" "$proto" "$port")"
                args+=(--add-rich-rule="$rule")
            else
                args+=(--add-port="${port}/${proto}")
            fi
            firewall-cmd "${args[@]}" >/dev/null 2>&1 || return 1
            ;;
        ufw)
            local comment args=()
            comment="$(tag_to_comment "$tag")"
            args=(allow)
            if [ "$src" != "-" ]; then
                args+=(from "$src" to any port "$port" proto "$proto" comment "$comment")
            else
                args+=("${port}/${proto}" comment "$comment")
            fi
            ufw "${args[@]}" >/dev/null 2>&1 || return 1
            ;;
        iptables)
            local comment args=()
            comment="$(tag_to_comment "$tag")"
            args=(-I INPUT 1)
            if [ "$src" != "-" ]; then
                args+=(-s "$src")
            fi
            args+=(-p "$proto" --dport "$port" -m comment --comment "$comment" -j ACCEPT)
            iptables "${args[@]}" >/dev/null 2>&1 || return 1
            ;;
        *)
            return 1
            ;;
    esac
}

fw_remove_record() {
    local rec="$1"
    local mgr scope zone kind src proto port tag
    IFS=$'\t' read -r mgr scope zone kind src proto port tag <<< "$rec"

    case "$mgr" in
        firewalld)
            local args=()
            if [ "$scope" = "permanent" ]; then
                args+=(--permanent)
            fi
            args+=(--zone="$zone")
            if [ "$kind" = "rich-rule" ]; then
                local rule
                rule="$(format_firewalld_rich_rule "$src" "$proto" "$port")"
                args+=(--remove-rich-rule="$rule")
            else
                args+=(--remove-port="${port}/${proto}")
            fi
            firewall-cmd "${args[@]}" >/dev/null 2>&1 || return 1
            ;;
        ufw)
            local args=(--force delete allow)
            if [ "$src" != "-" ]; then
                args+=(from "$src" to any port "$port" proto "$proto")
            else
                args+=("${port}/${proto}")
            fi
            ufw "${args[@]}" >/dev/null 2>&1 || return 1
            ;;
        iptables)
            local comment args=()
            comment="$(tag_to_comment "$tag")"
            args=(-D INPUT)
            if [ "$src" != "-" ]; then
                args+=(-s "$src")
            fi
            args+=(-p "$proto" --dport "$port" -m comment --comment "$comment" -j ACCEPT)
            iptables "${args[@]}" >/dev/null 2>&1 || return 1
            ;;
        *)
            return 1
            ;;
    esac
}

build_desired_records() {
    local mgr="$1"
    local sub="$2"
    local zone="${3:--}"
    local src="${sub:-"-"}"
    DESIRED_RECORDS=()

    case "$mgr" in
        firewalld)
            local kind="port"
            if [ "$src" != "-" ]; then
                kind="rich-rule"
            fi
            DESIRED_RECORDS+=(
                "$(printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" "firewalld" "runtime" "$zone" "$kind" "$src" "tcp" "50051" "grpc")"
                "$(printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" "firewalld" "runtime" "$zone" "$kind" "$src" "udp" "5353" "mdns")"
                "$(printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" "firewalld" "permanent" "$zone" "$kind" "$src" "tcp" "50051" "grpc")"
                "$(printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" "firewalld" "permanent" "$zone" "$kind" "$src" "udp" "5353" "mdns")"
            )
            ;;
        ufw)
            DESIRED_RECORDS+=(
                "$(printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" "ufw" "active" "-" "ufw-allow" "$src" "tcp" "50051" "grpc")"
                "$(printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" "ufw" "active" "-" "ufw-allow" "$src" "udp" "5353" "mdns")"
            )
            ;;
        iptables)
            DESIRED_RECORDS+=(
                "$(printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" "iptables" "active" "-" "iptables-accept" "$src" "tcp" "50051" "grpc")"
                "$(printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" "iptables" "active" "-" "iptables-accept" "$src" "udp" "5353" "mdns")"
            )
            ;;
    esac
}

array_contains() {
    local needle="$1"
    shift
    local item
    for item in "$@"; do
        if [ "$item" = "$needle" ]; then
            return 0
        fi
    done
    return 1
}

# Shared policy audit used by both --check and post-apply verification.
# Returns:
#   0 = all desired rules present
#   1 = one or more desired rules missing
#   2 = firewall query failed
verify_desired_policy() {
    local mgr="$1"
    local sub="$2"
    local zone="-"
    if [ "$mgr" = "firewalld" ]; then
        if ! zone="$(fw_read_zone)"; then
            return 2
        fi
    fi
    build_desired_records "$mgr" "$sub" "$zone"
    local pass=1
    local rec rc
    for rec in "${DESIRED_RECORDS[@]}"; do
        rc=0
        fw_policy_effective_checked "$rec" || rc=$?
        if [ "$rc" -eq 2 ]; then
            return 2
        elif [ "$rc" -ne 0 ]; then
            local _mgr _scope _zone _kind _src _proto _port _tag
            IFS=$'\t' read -r _mgr _scope _zone _kind _src _proto _port _tag <<< "$rec"
            echo "  [MISSING] ${_mgr} (${_scope}, zone=${_zone}) ${_port}/${_proto} source=${_src} not configured."
            pass=0
        fi
    done
    [ "$pass" -eq 1 ] && return 0 || return 1
}

show_preview() {
    local mgr="$1"
    local sub="$2"
    echo "================================================================================"
    echo "              AndroGrid Inbound Firewall Configuration Preview (Linux)         "
    echo "================================================================================"
    echo "Detected Firewall Manager: $mgr"
    echo "Remote Subnet Filter:      ${sub:-Any (All Inbound Sources)}"
    echo "Ownership Receipt File:    $RECEIPT_FILE"
    echo "Web UI Ingress (Port 8080): DISABLED (Host-Local 127.0.0.1:8080 only; use Caddy for TLS proxy)"
    echo ""
    echo "Target Inbound Rules:"
    echo "  - [TCP] Port 50051 : AndroGrid Worker Control Plane gRPC [REQ-OP-001]"
    echo "  - [UDP] Port 5353  : Multicast DNS Discovery Responder [REQ-OP-001]"
    echo ""
    echo "Ownership Lifecycle:"
    echo "  - Only rules created by this helper and recorded in $RECEIPT_FILE are owned"
    echo "  - Pre-existing and unrelated operator rules are preserved without claiming ownership"
    echo "================================================================================"
}

main() {
    local ACTION="check"
    local SUBNET="${SUBNET:-}"
    local UNATTENDED="${UNATTENDED:-0}"

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --preview|preview) ACTION="preview"; shift ;;
            --check|check) ACTION="check"; shift ;;
            --apply|apply|configure) ACTION="apply"; shift ;;
            --remove|remove) ACTION="remove"; shift ;;
            --subnet)
                if [ -n "${2:-}" ]; then
                    SUBNET="$2"
                    shift 2
                else
                    die "--subnet requires a CIDR argument (e.g., 192.168.1.0/24)"
                fi
                ;;
            --subnet=*)
                SUBNET="${1#*=}"
                shift
                ;;
            -y|--unattended|--force) UNATTENDED=1; shift ;;
            *) die "Unknown argument: $1" ;;
        esac
    done

    if [ -n "$SUBNET" ]; then
        validate_ipv4_cidr "$SUBNET" || die "Invalid --subnet IPv4 CIDR: $SUBNET"
    fi

    local MANAGER
    MANAGER="$(detect_manager)"

    case "$ACTION" in
        preview)
            show_preview "$MANAGER" "$SUBNET"
            exit 0
            ;;

        check)
            echo "[Audit] Checking existing firewall rules with manager: $MANAGER..."
            case "$MANAGER" in
                ufw|firewalld|iptables)
                    local rc=0
                    verify_desired_policy "$MANAGER" "$SUBNET" || rc=$?
                    if [ "$rc" -eq 2 ]; then
                        die "Firewall audit aborted due to firewall query error."
                    elif [ "$rc" -eq 0 ]; then
                        echo "Firewall audit PASSED: Inbound rules are properly configured."
                        exit 0
                    else
                        echo "Firewall audit INCOMPLETE: Run ./setup-firewall.sh --apply to configure."
                        exit 2
                    fi
                    ;;
                nftables)
                    echo "Error: nftables is active but automated rule management is not supported."
                    exit 2
                    ;;
                *)
                    echo "No supported active firewall manager detected (ufw, firewalld, iptables)."
                    echo "Ensure ports 50051 TCP and 5353 UDP are permitted on your host network interface."
                    exit 2
                    ;;
            esac
            ;;

        apply)
            show_preview "$MANAGER" "$SUBNET"

            if [ "$MANAGER" = "nftables" ]; then
                die "nftables is detected but automated rule management is not yet supported."
            fi
            if [ "$MANAGER" = "none" ]; then
                die "Cannot automatically configure firewall: no supported firewall manager active."
            fi

            if [ "$UNATTENDED" -eq 0 ]; then
                local confirm
                read -r -p "Do you want to proceed with applying these firewall rule changes? [y/N]: " confirm
                case "$confirm" in
                    [yY][eE][sS]|[yY]) ;;
                    *) echo "Operation cancelled by operator."; exit 0 ;;
                esac
            fi

            if [ "$(id -u)" -ne 0 ]; then
                die "Root privileges (sudo) required to configure Linux firewall rules."
            fi

            acquire_lock

            local OWNED_RECORDS=()
            if [ -f "$RECEIPT_FILE" ]; then
                local line
                while IFS= read -r line || [ -n "$line" ]; do
                    [ -n "$line" ] || continue
                    validate_receipt_record "$line" || die "Corrupt or invalid receipt record in $RECEIPT_FILE: $line"
                    OWNED_RECORDS+=("$line")
                done < "$RECEIPT_FILE"
            fi

            local ZONE="-"
            if [ "$MANAGER" = "firewalld" ]; then
                ZONE="$(fw_read_zone)" || die "Cannot determine firewalld default zone."
            fi
            build_desired_records "$MANAGER" "$SUBNET" "$ZONE"

            local CURRENT_OWNED=()
            if [ "${#OWNED_RECORDS[@]}" -gt 0 ]; then
                CURRENT_OWNED=("${OWNED_RECORDS[@]}")
            fi

            echo "Reconciling firewall rules with manager: $MANAGER..."

            # Step 1: Ensure every desired object exists; never claim pre-existing unowned objects
            local rec rc
            for rec in "${DESIRED_RECORDS[@]}"; do
                rc=0
                fw_object_exists_checked "$rec" || rc=$?
                if [ "$rc" -eq 2 ]; then
                    die "Failed to inspect existing firewall state during apply."
                fi

                if [ "${#OWNED_RECORDS[@]}" -gt 0 ] && array_contains "$rec" "${OWNED_RECORDS[@]}"; then
                    # Already owned: re-add only if missing
                    if [ "$rc" -ne 0 ]; then
                        fw_add_record "$rec" || die "Failed to restore owned firewall rule: $rec"
                        rc=0
                        fw_object_exists_checked "$rec" || rc=$?
                        [ "$rc" -eq 0 ] || die "Failed to verify restored owned firewall rule: $rec"
                    fi
                elif [ "$rc" -eq 0 ]; then
                    # Pre-existing unowned object: preserve without claiming ownership
                    echo "  [INFO] Preserving pre-existing unowned rule without claiming ownership."
                else
                    # Absent: persist creation intent first, then add and verify
                    CURRENT_OWNED+=("$rec")
                    write_receipt_atomic "${CURRENT_OWNED[@]}"
                    fw_add_record "$rec" || die "Failed to add firewall rule: $rec"
                    rc=0
                    fw_object_exists_checked "$rec" || rc=$?
                    [ "$rc" -eq 0 ] || die "Failed to verify newly added firewall rule: $rec"
                fi
            done

            # Step 2: Remove obsolete owned rules using their stored scope/zone; retain on failure
            local FINAL_OWNED=()
            local remove_failed=0
            local old_rec
            for old_rec in "${CURRENT_OWNED[@]}"; do
                if array_contains "$old_rec" "${DESIRED_RECORDS[@]}"; then
                    FINAL_OWNED+=("$old_rec")
                else
                    rc=0
                    ensure_owned_absent "$old_rec" || rc=$?
                    if [ "$rc" -eq 2 ]; then
                        # Keep the last complete receipt. It includes every original owned
                        # object and every creation intent persisted during Step 1.
                        die "Query error while verifying removal of obsolete owned rule; complete receipt preserved: $old_rec"
                    elif [ "$rc" -ne 0 ]; then
                        echo "  [ERROR] Obsolete owned rule still present after removal: $old_rec" >&2
                        FINAL_OWNED+=("$old_rec")
                        remove_failed=1
                    fi
                fi
            done

            if [ "${#FINAL_OWNED[@]}" -gt 0 ]; then
                write_receipt_atomic "${FINAL_OWNED[@]}"
            else
                write_receipt_atomic
            fi

            if [ "$remove_failed" -ne 0 ]; then
                die "Failed to reconcile all obsolete owned firewall rules; remaining entries preserved in $RECEIPT_FILE."
            fi

            # Step 3: Post-apply shared policy audit
            echo "[Verification] Auditing active rules post-apply..."
            rc=0
            verify_desired_policy "$MANAGER" "$SUBNET" || rc=$?
            if [ "$rc" -eq 2 ]; then
                die "Post-apply audit aborted due to firewall query error."
            elif [ "$rc" -ne 0 ]; then
                die "Post-apply audit failed: Active rules do not match desired policy."
            fi

            echo "[OK] Firewall rules applied and verified successfully."
            exit 0
            ;;

        remove)
            show_preview "$MANAGER" "$SUBNET"

            if [ "$MANAGER" = "nftables" ]; then
                die "nftables is detected but automated rule management is not yet supported."
            fi
            if [ "$MANAGER" = "none" ]; then
                die "No supported active firewall manager found."
            fi

            if [ "$UNATTENDED" -eq 0 ]; then
                local confirm
                read -r -p "Do you want to proceed with removing owned AndroGrid firewall rules? [y/N]: " confirm
                case "$confirm" in
                    [yY][eE][sS]|[yY]) ;;
                    *) echo "Operation cancelled by operator."; exit 0 ;;
                esac
            fi

            if [ "$(id -u)" -ne 0 ]; then
                die "Root privileges (sudo) required to remove Linux firewall rules."
            fi

            acquire_lock

            if [ ! -f "$RECEIPT_FILE" ] || [ ! -s "$RECEIPT_FILE" ]; then
                echo "[INFO] No owned firewall rules recorded in $RECEIPT_FILE; leaving unowned rules untouched."
                exit 0
            fi

            local OWNED_RECORDS=()
            local line
            while IFS= read -r line || [ -n "$line" ]; do
                [ -n "$line" ] || continue
                validate_receipt_record "$line" || die "Corrupt or invalid receipt record in $RECEIPT_FILE: $line"
                OWNED_RECORDS+=("$line")
            done < "$RECEIPT_FILE"

            echo "Removing owned AndroGrid firewall rules..."
            local REMAINING_OWNED=()
            local remove_failed=0
            local query_failed=0
            local rec rc
            for rec in "${OWNED_RECORDS[@]}"; do
                rc=0
                ensure_owned_absent "$rec" || rc=$?
                if [ "$rc" -eq 2 ]; then
                    echo "  [ERROR] Query failure while verifying absence of owned rule: $rec" >&2
                    REMAINING_OWNED+=("$rec")
                    query_failed=1
                elif [ "$rc" -ne 0 ]; then
                    echo "  [ERROR] Owned rule still present after removal: $rec" >&2
                    REMAINING_OWNED+=("$rec")
                    remove_failed=1
                fi
            done

            if [ "${#REMAINING_OWNED[@]}" -gt 0 ]; then
                write_receipt_atomic "${REMAINING_OWNED[@]}"
            else
                write_receipt_atomic
            fi

            if [ "$query_failed" -ne 0 ]; then
                die "Post-removal verification aborted due to firewall query error; unverified entries preserved in $RECEIPT_FILE."
            fi
            if [ "$remove_failed" -ne 0 ]; then
                die "Failed to remove all owned AndroGrid firewall rules; remaining entries preserved in $RECEIPT_FILE for retry."
            fi

            echo "[OK] All owned AndroGrid firewall rules verified removed."
            exit 0
            ;;
    esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
