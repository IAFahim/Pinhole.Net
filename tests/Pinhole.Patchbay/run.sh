set -euo pipefail

suite=$(cd -- "$(dirname -- "$0")" && pwd)
output=$(realpath -m "${1:-artifacts/patchbay}")
mode=${2:-check}
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
umask 077
openssl rand -hex 16 > "$scratch/turn-key"

dotnet publish "$suite/Pinhole.Patchbay.csproj" -c Release -r linux-x64 --no-self-contained \
    -p:PublishSingleFile=true -warnaserror -o "$scratch/peer"
mkdir -p "$output"
cp -r "$suite/scenarios" "$suite/topos" "$output/"

run_lab() {
    local status=0
    local work="$scratch/$2"
    local evidence="$output/$2"
    PINHOLE_PATCHBAY_BREAK_PATH=$1 patchbay run "$suite/scenarios/real-sockets.toml" \
        "$suite/scenarios/turn.toml" "$suite/scenarios/lifecycle.toml" "$suite/scenarios/tls-identity.toml" --no-build --verbose \
        --timeout 65s --work-dir "$work" \
        --binary "network:path:$suite/network.sh" \
        --binary "lab:path:$suite/lab.sh" \
        --binary "peer:path:$scratch/peer/Pinhole.Patchbay" \
        --binary "iroh:path:$(command -v iroh-relay)" \
        --binary "turn-key:path:$scratch/turn-key" || status=$?
    if [[ -d $work/latest ]]; then
        while IFS= read -r -d '' file; do
            relative=${file#"$work/latest/"}
            mkdir -p "$(dirname "$evidence/$relative")"
            cp "$file" "$evidence/$relative"
        done < <(find -H "$work/latest" -type f \( -name 'device.*.log' -o -name 'sim.json' \
            -o -name 'results.json' -o -name 'manifest.json' \) -print0)
    fi
    return "$status"
}

case "$mode" in
    check)
        run_lab 0 normal
        awk '/session .*: new, .*username=<pinhole>.*cipher=[^, ]+, method=TLSv/ { sessions[$4] = 1 }
            END { exit (length(sessions) < 2) }' \
            "$scratch/normal/latest/turn-tls/device.services.coturn.stdout.log"
        if run_lab 1 broken; then
            echo 'Cutting the required routes unexpectedly passed.' >&2
            exit 1
        fi
        for scenario in udp-open udp-moderate udp-blocked; do
            evidence="$scratch/broken/latest/$scenario/device.dialer.dialer.stdout.log"
            jq -se '
                any(.[]; .result == "fail" and .role == "dialer" and
                    .phase == "connect" and .error == "TimeoutException") and
                any(.[]; .name == "fault_drops" and .packets > 0)
            ' "$evidence" > /dev/null
            echo "$scenario rejected the planted break (dial timeout and kernel fault drops)."
        done
        for scenario in turn-udp turn-tcp turn-tls; do
            evidence="$scratch/broken/latest/$scenario"
            jq -se 'any(.[]; .result == "fail" and .role == "dialer" and .phase == "data" and .error == "TimeoutException")' \
                "$evidence/device.dialer.dialer.stdout.log" > /dev/null
            jq -e '.fault_drops.packets > 0' "$evidence/device.dialer.dialer-evidence.stdout.log" > /dev/null
            echo "$scenario rejected the planted break (echo timeout and kernel fault drops)."
        done
        for scenario in relay-outage route-change; do
            evidence="$scratch/broken/latest/$scenario/device.dialer.dialer.stdout.log"
            jq -se 'any(.[]; .phase == "initial") and any(.[]; .result == "fail" and .role == "dialer" and
                .phase == "afterChange" and .error == "TimeoutException" and .elapsedMs >= 15000)' "$evidence" > /dev/null
            echo "$scenario rejected the planted break (15-second recovery timeout)."
        done
        jq -e '.event == "relay-restart-withheld"' \
            "$scratch/broken/latest/relay-outage/device.services.iroh-restarted.stdout.log" > /dev/null
        jq -e '.name == "signaling_drops" and .packets > 0' \
            "$scratch/broken/latest/route-change/device.dialer.route-fault-evidence.stdout.log" > /dev/null
        ;;
    break)
        run_lab 1 broken
        ;;
    *)
        echo 'Expected check or break mode.' >&2
        exit 2
        ;;
esac
