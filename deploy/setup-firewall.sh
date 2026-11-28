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

detect_manager() {
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        echo "ufw"
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
        echo "firewalld"
    elif command -v nft >/dev/null 2>&1 && systemctl is-active --quiet nftables; then
        echo "nftables"
    elif command -v iptables >/dev/null 2>&1; then
        echo "iptables"
    else
        echo "none"
    fi
}

MANAGER="$(detect_manager)"

show_preview() {
    echo "================================================================================"
    echo "              AndroGrid Inbound Firewall Configuration Preview (Linux)         "
    echo "================================================================================"
    echo "Detected Firewall Manager: $MANAGER"
    echo "Remote Subnet Filter:      ${SUBNET:-Any (All Inbound Sources)}"
    echo "Web UI Ingress (Port 8080): DISABLED (Host-Local 127.0.0.1:8080 only; use Caddy for TLS proxy)"
    echo ""
    echo "Target Inbound Rules:"
    echo "  - [TCP] Port 50051 : AndroGrid Worker Control Plane gRPC [REQ-OP-001]"
    echo "  - [UDP] Port 5353  : Multicast DNS Discovery Responder [REQ-OP-001]"
    echo ""
    echo "Owned Rules to be Migrated / Purged:"
    echo "  - Prior AndroGrid rules across all previously configured subnets"
    echo "  - Port 8080/tcp plaintext rule (if present)"
    echo "================================================================================"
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
                STATUS="$(ufw status verbose 2>&1 || true)"
                if echo "$STATUS" | grep -qi "Status: inactive"; then
                    echo "  [ERROR] ufw is inactive."
                    PASS=0
                else
                    if [ -n "$SUBNET" ]; then
                        if ! echo "$STATUS" | grep "50051/tcp" | grep -q "$SUBNET"; then
                            echo "  [MISSING] Scoped port 50051/tcp from $SUBNET not permitted in ufw."
                            PASS=0
                        fi
                        if ! echo "$STATUS" | grep "5353/udp" | grep -q "$SUBNET"; then
                            echo "  [MISSING] Scoped port 5353/udp from $SUBNET not permitted in ufw."
                            PASS=0
                        fi
                    else
                        if ! echo "$STATUS" | grep -E "50051/tcp.*ALLOW" >/dev/null 2>&1; then
                            echo "  [MISSING] Port 50051/tcp not permitted in ufw."
                            PASS=0
                        fi
                        if ! echo "$STATUS" | grep -E "5353/udp.*ALLOW" >/dev/null 2>&1; then
                            echo "  [MISSING] Port 5353/udp not permitted in ufw."
                            PASS=0
                        fi
                    fi
                fi
                ;;
            firewalld)
                ZONE="$(firewall-cmd --get-default-zone 2>/dev/null || echo 'public')"
                PORTS="$(firewall-cmd --zone="$ZONE" --list-ports 2>/dev/null || true)"
                RICH="$(firewall-cmd --zone="$ZONE" --list-rich-rules 2>/dev/null || true)"
                if [ -n "$SUBNET" ]; then
                    if ! echo "$RICH" | grep -E 'source address=["'\'']?'"$SUBNET"'["'\'']?' | grep -E 'port port=["'\'']?50051["'\'']?' | grep -q -E 'protocol=["'\'']?tcp["'\'']? accept'; then
                        echo "  [MISSING] Rich rule for subnet $SUBNET on port 50051/tcp not found in firewalld zone $ZONE."
                        PASS=0
                    fi
                    if ! echo "$RICH" | grep -E 'source address=["'\'']?'"$SUBNET"'["'\'']?' | grep -E 'port port=["'\'']?5353["'\'']?' | grep -q -E 'protocol=["'\'']?udp["'\'']? accept'; then
                        echo "  [MISSING] Rich rule for subnet $SUBNET on port 5353/udp not found in firewalld zone $ZONE."
                        PASS=0
                    fi
                else
                    if ! echo "$PORTS" | grep -q -E '(^|[[:space:]])50051/tcp([[:space:]]|$)' && ! echo "$RICH" | grep -E 'port port=["'\'']?50051["'\'']?' | grep -q -E 'protocol=["'\'']?tcp["'\'']? accept'; then
                        echo "  [MISSING] Port 50051/tcp not found in firewalld zone $ZONE."
                        PASS=0
                    fi
                    if ! echo "$PORTS" | grep -q -E '(^|[[:space:]])5353/udp([[:space:]]|$)' && ! echo "$RICH" | grep -E 'port port=["'\'']?5353["'\'']?' | grep -q -E 'protocol=["'\'']?udp["'\'']? accept'; then
                        echo "  [MISSING] Port 5353/udp not found in firewalld zone $ZONE."
                        PASS=0
                    fi
                fi
                ;;
            iptables)
                RULES="$(iptables -L INPUT -n -v 2>/dev/null || true)"
                if [ -n "$SUBNET" ]; then
                    if ! echo "$RULES" | grep -E "50051" | grep "AndroGrid" | grep -q "$SUBNET"; then
                        echo "  [MISSING] Scoped port 50051 TCP rule for $SUBNET with AndroGrid comment not found in iptables."
                        PASS=0
                    fi
                    if ! echo "$RULES" | grep -E "5353" | grep "AndroGrid" | grep -q "$SUBNET"; then
                        echo "  [MISSING] Scoped port 5353 UDP rule for $SUBNET with AndroGrid comment not found in iptables."
                        PASS=0
                    fi
                else
                    if ! echo "$RULES" | grep -E "50051" | grep -q "AndroGrid"; then
                        echo "  [MISSING] Port 50051 TCP rule with AndroGrid comment not found in iptables."
                        PASS=0
                    fi
                    if ! echo "$RULES" | grep -E "5353" | grep -q "AndroGrid"; then
                        echo "  [MISSING] Port 5353 UDP rule with AndroGrid comment not found in iptables."
                        PASS=0
                    fi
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
            echo "Error: nftables is detected but automated rule management is not yet supported. Please configure nftables rules manually or use iptables-nft translation layer." >&2
            exit 1
        fi

        if [ "$UNATTENDED" -eq 0 ]; then
            read -r -p "Do you want to proceed with applying these firewall rule changes? [y/N]: " confirm
            case "$confirm" in
                [yY][eE][sS]|[yY]) ;;
                *) echo "Operation cancelled by operator."; exit 0 ;;
            esac
        fi

        if [ "$(id -u)" -ne 0 ]; then
            echo "Error: Root privileges (sudo) required to configure Linux firewall rules." >&2
            exit 1
        fi

        case "$MANAGER" in
            ufw)
                echo "Configuring ufw rules..."
                # Purge prior AndroGrid rules across all subnets to guarantee clean migration
                while ufw status numbered 2>/dev/null | grep -E "AndroGrid" | head -n 1 | sed -E 's/\[ *([0-9]+)\].*/\1/' | xargs -r -I {} ufw --force delete {} >/dev/null 2>&1; do :; done
                if [ -n "$SUBNET" ]; then
                    ufw allow from "$SUBNET" to any port 50051 proto tcp comment 'AndroGrid Control Plane gRPC'
                    ufw allow from "$SUBNET" to any port 5353 proto udp comment 'AndroGrid mDNS Responder'
                else
                    ufw allow 50051/tcp comment 'AndroGrid Control Plane gRPC'
                    ufw allow 5353/udp comment 'AndroGrid mDNS Responder'
                fi
                # Purge obsolete plaintext web UI if previously opened
                ufw delete allow 8080/tcp >/dev/null 2>&1 || true
                echo "[OK] ufw configuration updated."
                ;;
            firewalld)
                echo "Configuring firewalld rules..."
                ZONE="$(firewall-cmd --get-default-zone 2>/dev/null || echo 'public')"
                # Reconcile and purge prior owned AndroGrid rich rules across all previous subnets
                while IFS= read -r r; do
                    [ -n "$r" ] || continue
                    firewall-cmd --permanent --zone="$ZONE" --remove-rich-rule="$r" >/dev/null 2>&1 || true
                done < <(firewall-cmd --zone="$ZONE" --list-rich-rules 2>/dev/null | grep -E 'port=["'\'']?(50051|5353)["'\'']?' || true)
                firewall-cmd --permanent --zone="$ZONE" --remove-port=50051/tcp >/dev/null 2>&1 || true
                firewall-cmd --permanent --zone="$ZONE" --remove-port=5353/udp >/dev/null 2>&1 || true

                # Add new desired rules
                if [ -n "$SUBNET" ]; then
                    firewall-cmd --permanent --zone="$ZONE" --add-rich-rule="rule family=\"ipv4\" source address=\"$SUBNET\" port port=\"50051\" protocol=\"tcp\" accept"
                    firewall-cmd --permanent --zone="$ZONE" --add-rich-rule="rule family=\"ipv4\" source address=\"$SUBNET\" port port=\"5353\" protocol=\"udp\" accept"
                else
                    firewall-cmd --permanent --zone="$ZONE" --add-port=50051/tcp
                    firewall-cmd --permanent --zone="$ZONE" --add-port=5353/udp
                fi
                firewall-cmd --permanent --zone="$ZONE" --remove-port=8080/tcp >/dev/null 2>&1 || true
                firewall-cmd --reload
                echo "[OK] firewalld configuration updated."
                ;;
            iptables)
                echo "Configuring iptables rules..."
                # Remove all prior AndroGrid rules across all subnets to guarantee complete policy migration
                while iptables -D INPUT $(iptables -L INPUT --line-numbers -n 2>/dev/null | grep -E "AndroGrid Control Plane gRPC|AndroGrid mDNS Responder" | head -n 1 | awk '{print $1}') 2>/dev/null; do :; done

                # Insert rules before any terminal DROP / REJECT
                if [ -n "$SUBNET" ]; then
                    iptables -I INPUT 1 -s "$SUBNET" -p tcp --dport 50051 -m comment --comment "AndroGrid Control Plane gRPC" -j ACCEPT
                    iptables -I INPUT 2 -s "$SUBNET" -p udp --dport 5353 -m comment --comment "AndroGrid mDNS Responder" -j ACCEPT
                else
                    iptables -I INPUT 1 -p tcp --dport 50051 -m comment --comment "AndroGrid Control Plane gRPC" -j ACCEPT
                    iptables -I INPUT 2 -p udp --dport 5353 -m comment --comment "AndroGrid mDNS Responder" -j ACCEPT
                fi
                echo "[OK] iptables rules configured at head of INPUT chain."
                ;;
            *)
                echo "Error: Cannot automatically configure firewall: no supported firewall manager active." >&2
                exit 1
                ;;
        esac

        # Verify active rules match intended configuration
        echo "[Verification] Auditing active rules post-apply..."
        case "$MANAGER" in
            ufw)
                if ! ufw status verbose 2>/dev/null | grep -q "50051"; then
                    echo "Error: Post-apply audit failed: port 50051/tcp not active in ufw." >&2
                    exit 1
                fi
                ;;
            firewalld)
                ZONE="$(firewall-cmd --get-default-zone 2>/dev/null || echo 'public')"
                RICH="$(firewall-cmd --zone="$ZONE" --list-rich-rules 2>/dev/null || true)"
                PORTS="$(firewall-cmd --zone="$ZONE" --list-ports 2>/dev/null || true)"
                if [ -n "$SUBNET" ]; then
                    if ! echo "$RICH" | grep -E 'source address=["'\'']?'"$SUBNET"'["'\'']?' | grep -E 'port port=["'\'']?50051["'\'']?' | grep -q -E 'protocol=["'\'']?tcp["'\'']? accept'; then
                        echo "Error: Post-apply audit failed: rich rule for $SUBNET on port 50051/tcp missing." >&2
                        exit 1
                    fi
                else
                    if ! echo "$PORTS" | grep -q -E '(^|[[:space:]])50051/tcp([[:space:]]|$)'; then
                        echo "Error: Post-apply audit failed: port 50051/tcp missing in firewalld." >&2
                        exit 1
                    fi
                fi
                ;;
            iptables)
                if ! iptables -L INPUT -n 2>/dev/null | grep -E "50051" | grep -q "AndroGrid"; then
                    echo "Error: Post-apply audit failed: iptables 50051 rule missing." >&2
                    exit 1
                fi
                ;;
        esac
        echo "[OK] Firewall rules applied and verified successfully."
        exit 0
        ;;

    remove)
        show_preview

        if [ "$MANAGER" = "nftables" ]; then
            echo "Error: nftables is detected but automated rule management is not yet supported." >&2
            exit 1
        fi

        if [ "$UNATTENDED" -eq 0 ]; then
            read -r -p "Do you want to proceed with removing these AndroGrid firewall rules? [y/N]: " confirm
            case "$confirm" in
                [yY][eE][sS]|[yY]) ;;
                *) echo "Operation cancelled by operator."; exit 0 ;;
            esac
        fi

        if [ "$(id -u)" -ne 0 ]; then
            echo "Error: Root privileges (sudo) required to remove Linux firewall rules." >&2
            exit 1
        fi

        case "$MANAGER" in
            ufw)
                echo "Removing ufw rules..."
                while ufw status numbered 2>/dev/null | grep -E "AndroGrid" | head -n 1 | sed -E 's/\[ *([0-9]+)\].*/\1/' | xargs -r -I {} ufw --force delete {} >/dev/null 2>&1; do :; done
                ;;
            firewalld)
                echo "Removing firewalld rules..."
                ZONE="$(firewall-cmd --get-default-zone 2>/dev/null || echo 'public')"
                while IFS= read -r r; do
                    [ -n "$r" ] || continue
                    firewall-cmd --permanent --zone="$ZONE" --remove-rich-rule="$r" >/dev/null 2>&1 || true
                done < <(firewall-cmd --zone="$ZONE" --list-rich-rules 2>/dev/null | grep -E 'port=["'\'']?(50051|5353)["'\'']?' || true)
                firewall-cmd --permanent --zone="$ZONE" --remove-port=50051/tcp >/dev/null 2>&1 || true
                firewall-cmd --permanent --zone="$ZONE" --remove-port=5353/udp >/dev/null 2>&1 || true
                firewall-cmd --permanent --zone="$ZONE" --remove-port=8080/tcp >/dev/null 2>&1 || true
                firewall-cmd --reload
                ;;
            iptables)
                echo "Removing iptables rules..."
                while iptables -D INPUT $(iptables -L INPUT --line-numbers -n 2>/dev/null | grep -E "AndroGrid Control Plane gRPC|AndroGrid mDNS Responder" | head -n 1 | awk '{print $1}') 2>/dev/null; do :; done
                ;;
            *)
                echo "No active firewall manager found to remove rules from."
                ;;
        esac

        # Verify complete truthful absence of owned rules
        case "$MANAGER" in
            iptables)
                if iptables -L INPUT -n 2>/dev/null | grep -q -E "AndroGrid Control Plane gRPC|AndroGrid mDNS Responder"; then
                    echo "Error: Failed to remove all AndroGrid iptables rules." >&2
                    exit 1
                fi
                ;;
            ufw)
                if ufw status verbose 2>/dev/null | grep -q "AndroGrid"; then
                    echo "Error: Failed to remove all AndroGrid ufw rules." >&2
                    exit 1
                fi
                ;;
            firewalld)
                ZONE="$(firewall-cmd --get-default-zone 2>/dev/null || echo 'public')"
                REMAINING_RICH="$(firewall-cmd --zone="$ZONE" --list-rich-rules 2>/dev/null | grep -E 'port=["'\'']?(50051|5353)["'\'']?' || true)"
                REMAINING_PORTS="$(firewall-cmd --zone="$ZONE" --list-ports 2>/dev/null | grep -E '(^|[[:space:]])(50051/tcp|5353/udp)([[:space:]]|$)' || true)"
                if [ -n "$REMAINING_RICH" ] || [ -n "$REMAINING_PORTS" ]; then
                    echo "Error: Failed to remove all AndroGrid firewalld rules. Remaining rich rules: $REMAINING_RICH, remaining ports: $REMAINING_PORTS" >&2
                    exit 1
                fi
                ;;
        esac
        echo "[OK] All AndroGrid firewall rules verified removed."
        exit 0
        ;;
esac
