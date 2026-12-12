set -euo pipefail

turn_port() {
    case "$1" in
        turn-udp) protocol=udp; port=3478 ;;
        turn-tcp) protocol=tcp; port=3478 ;;
        turn-tls) protocol=tcp; port=5349 ;;
        *) exit 2 ;;
    esac
}

case "$1" in
    peer)
        export SSL_CERT_FILE=$2
        shift 2
        app=$1
        shift
        exec "$app" extended "$@"
        ;;
    turn-server)
        mode=$2
        addr=$3
        cert=$4
        key=$5
        secret=$6
        exchange=$7
        turn_port "$mode"
        case "$mode" in
            turn-udp) listeners=(--no-tcp --no-tls) ;;
            turn-tcp) listeners=(--no-udp --no-tls) ;;
            turn-tls) listeners=(--no-udp --no-tcp --tls-listening-port="$port" --cert="$cert" --pkey="$key" --verbose) ;;
        esac
        exec turnserver -n --listening-ip="$addr" --relay-ip="$addr" --listening-port="$port" \
            --realm=pinhole.patchbay --lt-cred-mech --user="pinhole:$(<"$secret")" \
            --no-cli --no-dtls --no-tcp-relay --no-multicast-peers --relay-threads=1 \
            --userdb="$exchange.turn.sqlite" --pidfile="$exchange.turn.pid" --log-file=stdout \
            "${listeners[@]}"
        ;;
    turn-ready)
        turn_port "$2"
        probe=-Hltn
        if [[ $protocol == udp ]]; then probe=-Hlun; fi
        for attempt in {1..25}; do
            if [[ -n $(ss "$probe" "sport = :$port") ]]; then
                if [[ $2 == turn-tls ]]; then
                    timeout 3 openssl s_client -brief -connect "$3:$port" -verify_ip "$3" -CAfile "$4" \
                        -verify_return_error </dev/null
                fi
                exit 0
            fi
            sleep 0.2
        done
        echo "The $2 listener did not become ready." >&2
        exit 1
        ;;
    turn-firewall)
        turn_port "$2"
        nft -f - <<NFT
table inet pinhole_turn {
    counter tx {}
    counter rx {}
    counter fault_drops {}
    chain ingress {
        type filter hook input priority -10; policy accept;
        ip saddr $3 $protocol sport $port counter name rx accept
        meta l4proto { tcp, udp } counter drop
    }
    chain egress {
        type filter hook output priority -10; policy accept;
        ip daddr $3 $protocol dport $port counter name tx accept
        meta l4proto { tcp, udp } counter drop
    }
}
NFT
        nft list table inet pinhole_turn
        ;;
    turn-reset)
        nft reset counter inet pinhole_turn rx
        nft reset counter inet pinhole_turn tx
        ;;
    turn-start)
        turn_port "$2"
        if [[ ${PINHOLE_PATCHBAY_BREAK_PATH:-0} == 1 ]]; then
            nft insert rule inet pinhole_turn egress ip daddr "$3" "$protocol" dport "$port" counter name fault_drops drop
        fi
        touch "$4.start"
        ;;
    turn-evidence)
        minimum=1792
        if [[ ${PINHOLE_PATCHBAY_BREAK_PATH:-0} == 1 ]]; then minimum=0; fi
        nft -j list table inet pinhole_turn | jq -ce --argjson minimum "$minimum" '
            [.nftables[].counter | select(. != null) | {key: .name, value: {packets, bytes}}] |
            from_entries | select(.rx.bytes >= $minimum and .tx.bytes >= $minimum)'
        ;;
    relay|restart-relay)
        if [[ $1 == restart-relay && ${PINHOLE_PATCHBAY_BREAK_PATH:-0} == 1 ]]; then
            echo '{"event":"relay-restart-withheld"}'
            exit 0
        fi
        printf '%s\n' "$$" > "$4.iroh.pid"
        printf '{"event":"relay-started","pid":%s}\n' "$$"
        exec "$2" --config-path "$3"
        ;;
    relay-ready)
        if [[ ${4:-} == replacement && ${PINHOLE_PATCHBAY_BREAK_PATH:-0} == 1 ]]; then
            test -z "$(ss -Hltn 'sport = :8443')"
            exit
        fi
        for attempt in {1..25}; do
            if curl --silent --noproxy '*' --cacert "$3" --max-time 1 "https://$2:8443/" >/dev/null; then
                exit 0
            fi
            sleep 0.2
        done
        echo 'The local iroh TLS listener did not become ready.' >&2
        exit 1
        ;;
    stop-relay)
        pid=$(<"$2.iroh.pid")
        kill -TERM "$pid"
        printf '{"event":"relay-stopped","pid":%s}\n' "$pid"
        ;;
    relay-offline)
        test -z "$(ss -Hltn 'sport = :8443')"
        touch "$2.changed"
        echo '{"event":"relay-offline","port":8443}'
        ;;
    initial-route)
        ip -j route get "$2" | jq -ce '.[0] | select(.dev == "eth0")'
        if [[ ${PINHOLE_PATCHBAY_BREAK_PATH:-0} == 1 ]]; then
            nft -f - <<NFT
table inet pinhole_route {
    counter signaling_drops {}
    chain egress {
        type filter hook output priority -10; policy accept;
        oifname "eth1" ip daddr $2 tcp dport 8443 counter name signaling_drops drop
    }
}
NFT
        fi
        ;;
    route-evidence)
        ip -j route get "$2" | jq -ce '.[0] | select(.dev == "eth1")'
        ip -j link show dev eth0 | jq -ce '.[0] | select(.flags | index("UP") == null)'
        touch "$3.changed"
        ;;
    route-fault-evidence)
        if [[ ${PINHOLE_PATCHBAY_BREAK_PATH:-0} == 1 ]]; then
            nft -j list counter inet pinhole_route signaling_drops |
                jq -ce '.nftables[].counter | select(.name == "signaling_drops" and .packets > 0)'
        fi
        ;;
    *) exit 2 ;;
esac
