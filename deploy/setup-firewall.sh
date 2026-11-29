#!/usr/bin/env bash
#
# Canonical Turnkey Inbound Firewall Helper for AndroGrid Orchestrator (Linux).
#
# Detects active firewall tooling (ufw, firewalld, nftables, or iptables),
# previews rule mutations, requires explicit consent, and configures ingress
# for control plane gRPC (50051 TCP) and mDNS discovery (5353 UDP).
# Web UI (8080) remains host-local loopback by default; use Caddy for TLS LAN proxy.
#
# Traces to: [REQ-OP-001], [INV-001], [INV-002], [NFR-SEC-001], Gate L-02

set -euo pipefail

ACTION="${1:-check}"
SUBNET="${SUBNET:-}"
UNATTENDED="${UNATTENDED:-0}"
RECEIPT_FILE="${ANDROGRID_FIREWALL_RECEIPT:-/var/lib/androgrid/firewall/owned-rules.tsv}"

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
                echo "Error: --subnet requires a CIDR argument (e.g., 192.168.1.0/24)" >&2
                exit 1
            fi
            ;;
        --subnet=*)
            SUBNET="${1#*=}"
            shift
            ;;
        -y|--unattended|--force) UNATTENDED=1; shift ;;
        *) shift ;;
    esac
done

die() {
    echo "Error: $*" >&2
    exit 1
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

MANAGER="$(detect_manager)"

fw_read_zone() {
    local zone
    zone="$(firewall-cmd --get-default-zone 2>/dev/null)" || die "Failed to query firewalld default zone"
    [ -n "$zone" ] || zone="public"
    echo "$zone"
}

fw_read_rich_rules() {
    local zone="$1"
    firewall-cmd --zone="$zone" --list-rich-rules 2>/dev/null || die "Failed to query firewalld rich rules for zone $zone"
}

fw_read_ports() {
    local zone="$1"
    firewall-cmd --zone="$zone" --list-ports 2>/dev/null || die "Failed to query firewalld ports for zone $zone"
}

verify_ufw_policy() {
    local subnet="$1"
    local status
    status="$(ufw status verbose 2>/dev/null)" || die "Failed to query ufw status"
    if echo "$status" | grep -qi "Status: inactive"; then
        echo "  [ERROR] ufw is inactive."
        return 1
    fi
    local pass=1
    if [ -n "$subnet" ]; then
        if ! echo "$status" | grep "50051/tcp" | grep -q "$subnet"; then
            echo "  [MISSING] Scoped port 50051/tcp from $subnet not permitted in ufw."
            pass=0
        fi
        if ! echo "$status" | grep "5353/udp" | grep -q "$subnet"; then
            echo "  [MISSING] Scoped port 5353/udp from $subnet not permitted in ufw."
            pass=0
        fi
    else
        if ! echo "$status" | grep -E "50051/tcp.*ALLOW" >/dev/null 2>&1; then
            echo "  [MISSING] Port 50051/tcp not permitted in ufw."
            pass=0
        fi
        if ! echo "$status" | grep -E "5353/udp.*ALLOW" >/dev/null 2>&1; then
            echo "  [MISSING] Port 5353/udp not permitted in ufw."
            pass=0
        fi
    fi
    [ "$pass" -eq 1 ]
}

verify_firewalld_policy() {
    local zone="$1"
    local subnet="$2"
    local rich ports pass=1
    rich="$(fw_read_rich_rules "$zone")"
    ports="$(fw_read_ports "$zone")"

    if [ -n "$subnet" ]; then
        local tcp_rule="rule family=\"ipv4\" source address=\"$subnet\" port port=\"50051\" protocol=\"tcp\" accept"
        local udp_rule="rule family=\"ipv4\" source address=\"$subnet\" port port=\"5353\" protocol=\"udp\" accept"
        if ! echo "$rich" | grep -F -x "$tcp_rule" >/dev/null 2>&1; then
            echo "  [MISSING] Rich rule for subnet $subnet on port 50051/tcp not found in firewalld zone $zone."
            pass=0
        fi
        if ! echo "$rich" | grep -F -x "$udp_rule" >/dev/null 2>&1; then
            echo "  [MISSING] Rich rule for subnet $subnet on port 5353/udp not found in firewalld zone $zone."
            pass=0
        fi
    else
        if ! echo "$ports" | grep -q -E '(^|[[:space:]])50051/tcp([[:space:]]|$)'; then
            echo "  [MISSING] Port 50051/tcp not found in firewalld zone $zone."
            pass=0
        fi
        if ! echo "$ports" | grep -q -E '(^|[[:space:]])5353/udp([[:space:]]|$)'; then
            echo "  [MISSING] Port 5353/udp not found in firewalld zone $zone."
            pass=0
        fi
    fi
    [ "$pass" -eq 1 ]
}

verify_iptables_policy() {
    local subnet="$1"
    local rules pass=1
    rules="$(iptables -L INPUT -n -v 2>/dev/null)" || die "Failed to query iptables rules"
    if [ -n "$subnet" ]; then
        if ! echo "$rules" | grep -E "50051" | grep "AndroGrid" | grep -q "$subnet"; then
            echo "  [MISSING] Scoped port 50051 TCP rule for $subnet with AndroGrid comment not found in iptables."
            pass=0
        fi
        if ! echo "$rules" | grep -E "5353" | grep "AndroGrid" | grep -q "$subnet"; then
            echo "  [MISSING] Scoped port 5353 UDP rule for $subnet with AndroGrid comment not found in iptables."
            pass=0
        fi
    else
        if ! echo "$rules" | grep -E "50051" | grep -q "AndroGrid"; then
            echo "  [MISSING] Port 50051 TCP rule with AndroGrid comment not found in iptables."
            pass=0
        fi
        if ! echo "$rules" | grep -E "5353" | grep -q "AndroGrid"; then
            echo "  [MISSING] Port 5353 UDP rule with AndroGrid comment not found in iptables."
            pass=0
        fi
    fi
    [ "$pass" -eq 1 ]
}

show_preview() {
    echo "================================================================================"
    echo "              AndroGrid Inbound Firewall Configuration Preview (Linux)         "
    echo "================================================================================"
    echo "Detected Firewall Manager: $MANAGER"
    echo "Remote Subnet Filter:      ${SUBNET:-Any (All Inbound Sources)}"
    echo "Ownership Receipt File:    $RECEIPT_FILE"
    echo "Web UI Ingress (Port 8080): DISABLED (Host-Local 127.0.0.1:8080 only; use Caddy for TLS proxy)"
    echo ""
    echo "Target Inbound Rules:"
    echo "  - [TCP] Port 50051 : AndroGrid Worker Control Plane gRPC [REQ-OP-001]"
    echo "  - [UDP] Port 5353  : Multicast DNS Discovery Responder [REQ-OP-001]"
    echo ""
    echo "Ownership Lifecycle:"
    echo "  - Only rules recorded in $RECEIPT_FILE (or exact AndroGrid rules) are managed"
    echo "  - Unrelated operator rules and custom port configurations are strictly preserved"
    echo "================================================================================"
}

get_desired_rules() {
    local mgr="$1"
    local sub="$2"
    case "$mgr" in
        firewalld)
            if [ -n "$sub" ]; then
                printf "%s\t%s\t%s\n" "firewalld" "rich-rule" "rule family=\"ipv4\" source address=\"$sub\" port port=\"50051\" protocol=\"tcp\" accept"
                printf "%s\t%s\t%s\n" "firewalld" "rich-rule" "rule family=\"ipv4\" source address=\"$sub\" port port=\"5353\" protocol=\"udp\" accept"
            else
                printf "%s\t%s\t%s\n" "firewalld" "port" "50051/tcp"
                printf "%s\t%s\t%s\n" "firewalld" "port" "5353/udp"
            fi
            ;;
        ufw)
            if [ -n "$sub" ]; then
                printf "%s\t%s\t%s\n" "ufw" "rule" "allow from $sub to any port 50051 proto tcp comment 'AndroGrid Control Plane gRPC'"
                printf "%s\t%s\t%s\n" "ufw" "rule" "allow from $sub to any port 5353 proto udp comment 'AndroGrid mDNS Responder'"
            else
                printf "%s\t%s\t%s\n" "ufw" "rule" "allow 50051/tcp comment 'AndroGrid Control Plane gRPC'"
                printf "%s\t%s\t%s\n" "ufw" "rule" "allow 5353/udp comment 'AndroGrid mDNS Responder'"
            fi
            ;;
        iptables)
            if [ -n "$sub" ]; then
                printf "%s\t%s\t%s\n" "iptables" "rule" "-s $sub -p tcp --dport 50051 -m comment --comment \"AndroGrid Control Plane gRPC\" -j ACCEPT"
                printf "%s\t%s\t%s\n" "iptables" "rule" "-s $sub -p udp --dport 5353 -m comment --comment \"AndroGrid mDNS Responder\" -j ACCEPT"
            else
                printf "%s\t%s\t%s\n" "iptables" "rule" "-p tcp --dport 50051 -m comment --comment \"AndroGrid Control Plane gRPC\" -j ACCEPT"
                printf "%s\t%s\t%s\n" "iptables" "rule" "-p udp --dport 5353 -m comment --comment \"AndroGrid mDNS Responder\" -j ACCEPT"
            fi
            ;;
    esac
}

fw_remove_rule() {
    local mgr="$1"
    local type="$2"
    local spec="$3"
    case "$mgr" in
        firewalld)
            local zone
            zone="$(fw_read_zone)"
            if [ "$type" = "rich-rule" ]; then
                firewall-cmd --permanent --zone="$zone" --remove-rich-rule="$spec" >/dev/null 2>&1 || true
            elif [ "$type" = "port" ]; then
                firewall-cmd --permanent --zone="$zone" --remove-port="$spec" >/dev/null 2>&1 || true
            fi
            ;;
        ufw)
            ufw delete $spec >/dev/null 2>&1 || true
            ;;
        iptables)
            eval "iptables -D INPUT $spec >/dev/null 2>&1 || true"
            ;;
    esac
}

fw_add_rule() {
    local mgr="$1"
    local type="$2"
    local spec="$3"
    case "$mgr" in
        firewalld)
            local zone
            zone="$(fw_read_zone)"
            if [ "$type" = "rich-rule" ]; then
                firewall-cmd --permanent --zone="$zone" --add-rich-rule="$spec" >/dev/null 2>&1 || die "Failed to add firewalld rich rule: $spec"
            elif [ "$type" = "port" ]; then
                firewall-cmd --permanent --zone="$zone" --add-port="$spec" >/dev/null 2>&1 || die "Failed to add firewalld port: $spec"
            fi
            ;;
        ufw)
            eval "ufw $spec >/dev/null 2>&1" || die "Failed to add ufw rule: $spec"
            ;;
        iptables)
            eval "iptables -I INPUT 1 $spec >/dev/null 2>&1" || die "Failed to insert iptables rule: $spec"
            ;;
    esac
}

case "$ACTION" in
    preview)
        show_preview
        exit 0
        ;;

    check)
        echo "[Audit] Checking existing firewall rules with manager: $MANAGER..."
        PASS=1
        case "$MANAGER" in
            ufw)
                verify_ufw_policy "$SUBNET" || PASS=0
                ;;
            firewalld)
                ZONE="$(fw_read_zone)"
                verify_firewalld_policy "$ZONE" "$SUBNET" || PASS=0
                ;;
            iptables)
                verify_iptables_policy "$SUBNET" || PASS=0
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

        if [ "$PASS" -eq 1 ]; then
            echo "Firewall audit PASSED: Inbound rules are properly configured."
            exit 0
        else
            echo "Firewall audit INCOMPLETE: Run ./setup-firewall.sh --apply to configure."
            exit 2
        fi
        ;;

    apply)
        show_preview

        if [ "$MANAGER" = "nftables" ]; then
            die "nftables is detected but automated rule management is not yet supported. Please configure nftables rules manually or use iptables-nft translation layer."
        fi

        if [ "$UNATTENDED" -eq 0 ]; then
            read -r -p "Do you want to proceed with applying these firewall rule changes? [y/N]: " confirm
            case "$confirm" in
                [yY][eE][sS]|[yY]) ;;
                *) echo "Operation cancelled by operator."; exit 0 ;;
            esac
        fi

        if [ "$(id -u)" -ne 0 ]; then
            die "Root privileges (sudo) required to configure Linux firewall rules."
        fi

        DESIRED_RULES="$(get_desired_rules "$MANAGER" "$SUBNET")"

        echo "Reconciling firewall rules with manager: $MANAGER..."
        if [ -f "$RECEIPT_FILE" ]; then
            while IFS=$'\t' read -r r_mgr r_type r_spec || [ -n "$r_mgr" ]; do
                [ -n "$r_mgr" ] || continue
                keep=0
                while IFS=$'\t' read -r d_mgr d_type d_spec || [ -n "$d_mgr" ]; do
                    if [ "$r_mgr" = "$d_mgr" ] && [ "$r_type" = "$d_type" ] && [ "$r_spec" = "$d_spec" ]; then
                        keep=1
                        break
                    fi
                done <<< "$DESIRED_RULES"
                if [ "$keep" -eq 0 ]; then
                    fw_remove_rule "$r_mgr" "$r_type" "$r_spec"
                fi
            done < "$RECEIPT_FILE"
        else
            case "$MANAGER" in
                firewalld)
                    ZONE="$(fw_read_zone)"
                    while IFS= read -r r; do
                        [ -n "$r" ] || continue
                        firewall-cmd --permanent --zone="$ZONE" --remove-rich-rule="$r" >/dev/null 2>&1 || true
                    done < <(fw_read_rich_rules "$ZONE" | grep -E 'port port=["'\'']?(50051|5353)["'\'']?' | grep 'accept' || true)
                    firewall-cmd --permanent --zone="$ZONE" --remove-port=50051/tcp >/dev/null 2>&1 || true
                    firewall-cmd --permanent --zone="$ZONE" --remove-port=5353/udp >/dev/null 2>&1 || true
                    ;;
                ufw)
                    while ufw status numbered 2>/dev/null | grep -E "AndroGrid" | head -n 1 | sed -E 's/\[ *([0-9]+)\].*/\1/' | xargs -r -I {} ufw --force delete {} >/dev/null 2>&1; do :; done
                    ;;
                iptables)
                    while iptables -D INPUT $(iptables -L INPUT --line-numbers -n 2>/dev/null | grep -E "AndroGrid Control Plane gRPC|AndroGrid mDNS Responder" | head -n 1 | awk '{print $1}') 2>/dev/null; do :; done
                    ;;
            esac
        fi

        while IFS=$'\t' read -r d_mgr d_type d_spec || [ -n "$d_mgr" ]; do
            [ -n "$d_mgr" ] || continue
            fw_add_rule "$d_mgr" "$d_type" "$d_spec"
        done <<< "$DESIRED_RULES"

        if [ "$MANAGER" = "firewalld" ]; then
            firewall-cmd --reload || die "Failed to reload firewalld"
        fi

        mkdir -p "$(dirname "$RECEIPT_FILE")"
        printf "%s\n" "$DESIRED_RULES" > "$RECEIPT_FILE"

        echo "[Verification] Auditing active rules post-apply..."
        POST_AUDIT_PASS=1
        case "$MANAGER" in
            ufw)
                verify_ufw_policy "$SUBNET" || POST_AUDIT_PASS=0
                ;;
            firewalld)
                ZONE="$(fw_read_zone)"
                verify_firewalld_policy "$ZONE" "$SUBNET" || POST_AUDIT_PASS=0
                ;;
            iptables)
                verify_iptables_policy "$SUBNET" || POST_AUDIT_PASS=0
                ;;
        esac

        if [ "$POST_AUDIT_PASS" -ne 1 ]; then
            die "Post-apply audit failed: Active rules do not match desired policy."
        fi

        echo "[OK] Firewall rules applied and verified successfully."
        exit 0
        ;;

    remove)
        show_preview

        if [ "$MANAGER" = "nftables" ]; then
            die "nftables is detected but automated rule management is not yet supported."
        fi

        if [ "$UNATTENDED" -eq 0 ]; then
            read -r -p "Do you want to proceed with removing these AndroGrid firewall rules? [y/N]: " confirm
            case "$confirm" in
                [yY][eE][sS]|[yY]) ;;
                *) echo "Operation cancelled by operator."; exit 0 ;;
            esac
        fi

        if [ "$(id -u)" -ne 0 ]; then
            die "Root privileges (sudo) required to remove Linux firewall rules."
        fi

        echo "Removing AndroGrid firewall rules with manager: $MANAGER..."
        if [ -f "$RECEIPT_FILE" ]; then
            while IFS=$'\t' read -r r_mgr r_type r_spec || [ -n "$r_mgr" ]; do
                [ -n "$r_mgr" ] || continue
                fw_remove_rule "$r_mgr" "$r_type" "$r_spec"
            done < "$RECEIPT_FILE"
            rm -f "$RECEIPT_FILE"
        else
            case "$MANAGER" in
                firewalld)
                    ZONE="$(fw_read_zone)"
                    while IFS= read -r r; do
                        [ -n "$r" ] || continue
                        firewall-cmd --permanent --zone="$ZONE" --remove-rich-rule="$r" >/dev/null 2>&1 || true
                    done < <(fw_read_rich_rules "$ZONE" | grep -E 'port port=["'\'']?(50051|5353)["'\'']?' | grep 'accept' || true)
                    firewall-cmd --permanent --zone="$ZONE" --remove-port=50051/tcp >/dev/null 2>&1 || true
                    firewall-cmd --permanent --zone="$ZONE" --remove-port=5353/udp >/dev/null 2>&1 || true
                    ;;
                ufw)
                    while ufw status numbered 2>/dev/null | grep -E "AndroGrid" | head -n 1 | sed -E 's/\[ *([0-9]+)\].*/\1/' | xargs -r -I {} ufw --force delete {} >/dev/null 2>&1; do :; done
                    ;;
                iptables)
                    while iptables -D INPUT $(iptables -L INPUT --line-numbers -n 2>/dev/null | grep -E "AndroGrid Control Plane gRPC|AndroGrid mDNS Responder" | head -n 1 | awk '{print $1}') 2>/dev/null; do :; done
                    ;;
            esac
        fi

        if [ "$MANAGER" = "firewalld" ]; then
            firewall-cmd --reload || die "Failed to reload firewalld"
        fi

        echo "[Verification] Auditing active rules post-remove..."
        case "$MANAGER" in
            firewalld)
                ZONE="$(fw_read_zone)"
                remaining_rich="$(fw_read_rich_rules "$ZONE" | grep -E 'port port=["'\'']?(50051|5353)["'\'']?' | grep 'accept' || true)"
                remaining_ports="$(fw_read_ports "$ZONE" | grep -E '(^|[[:space:]])(50051/tcp|5353/udp)([[:space:]]|$)' || true)"
                if [ -n "$remaining_rich" ] || [ -n "$remaining_ports" ]; then
                    die "Failed to remove all AndroGrid firewalld rules. Remaining rich rules: $remaining_rich, remaining ports: $remaining_ports"
                fi
                ;;
            ufw)
                status="$(ufw status verbose 2>/dev/null)" || die "Failed to query ufw status"
                if echo "$status" | grep -q "AndroGrid"; then
                    die "Failed to remove all AndroGrid ufw rules."
                fi
                ;;
            iptables)
                rules="$(iptables -L INPUT -n 2>/dev/null)" || die "Failed to query iptables rules"
                if echo "$rules" | grep -q -E "AndroGrid Control Plane gRPC|AndroGrid mDNS Responder"; then
                    die "Failed to remove all AndroGrid iptables rules."
                fi
                ;;
        esac

        echo "[OK] All AndroGrid firewall rules verified removed."
        exit 0
        ;;
esac
