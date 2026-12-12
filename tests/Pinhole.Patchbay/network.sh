set -euo pipefail

counter() {
    nft -j list counter inet pinhole "$1" |
        jq -ce --arg name "$1" --argjson packets "${2:-1}" --argjson bytes "${3:-0}" '
            .nftables[].counter | select(.name == $name and .packets >= $packets and .bytes >= $bytes)
        '
}

case "$1" in
    firewall)
        role=$2
        route=$3
        nft -f - <<'NFT'
table inet pinhole {
    counter turn_drops {}
    counter fault_drops {}
    counter direct_rx {}
    counter direct_tx {}
    chain ingress { type filter hook input priority -10; policy accept; }
    chain egress { type filter hook output priority -10; policy accept; }
}
NFT
        if [[ $role == services ]]; then
            nft add rule inet pinhole ingress udp dport 3478 counter name turn_drops drop
        elif [[ $route == relay ]]; then
            nft add rule inet pinhole ingress meta l4proto udp counter drop
        fi
        if [[ $role == dialer && ${PINHOLE_PATCHBAY_BREAK_PATH:-0} == 1 ]]; then
            if [[ $route == direct ]]; then
                nft add rule inet pinhole egress udp dport '!=' 3478 counter name fault_drops drop
            else
                nft add rule inet pinhole egress tcp dport 8443 counter name fault_drops drop
            fi
        fi
        nft list table inet pinhole
        ;;
    turn)
        exec turnserver -n --listening-ip="$2" --relay-ip="$2" --listening-port=3478 \
            --realm=pinhole.patchbay --lt-cred-mech --user="pinhole:$(<"$3")" \
            --no-cli --no-tcp --no-tls --no-dtls --no-multicast-peers --relay-threads=1 \
            --userdb="$4.turn.sqlite" --pidfile="$4.turn.pid" --log-file=stdout
        ;;
    ready)
        for attempt in {1..20}; do
            if [[ -n $(ss -Hlun 'sport = :3478') ]] && \
                curl --silent --noproxy '*' --cacert "$3" --max-time 1 "https://$2:8443/" > /dev/null; then
                exit 0
            fi
            sleep 0.2
        done
        echo 'The local coturn UDP or iroh TLS listener did not become ready.' >&2
        exit 1
        ;;
    peer)
        export SSL_CERT_FILE=$2
        shift 2
        if [[ $2 == host ]]; then
            exec "$@"
        fi
        status=0
        "$@" || status=$?
        if [[ ${PINHOLE_PATCHBAY_BREAK_PATH:-0} == 1 ]]; then
            counter fault_drops
        fi
        exit "$status"
        ;;
    counter)
        counter "${@:2}"
        ;;
    direct-counters)
        counter direct_rx 3 448
        counter direct_tx 3 448
        ;;
    *)
        exit 2
        ;;
esac
