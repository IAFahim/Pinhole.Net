#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
framework=${1:-net10.0}
while read -r sha file; do
  test "$(git hash-object "$file")" = "$sha"
done < exact-blobs.txt
export DOTNET_CLI_HOME="$PWD/.cli" NUGET_PACKAGES="$PWD/.packages"
export DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
dotnet build Discriminator.csproj -c Release --configfile NuGet.Config -m:1 -p:UseSharedCompilation=false -p:TargetFramework="$framework"
dll="bin/Release/$framework/Discriminator.dll"
result=$(mktemp "$PWD/receipt.XXXXXX")
for spec in 'cold' 'warm' 'plant' 'warm' 'cold' 'plant' 'cold' 'warm' 'cold --scalar' 'warm --scalar' 'plant --scalar'; do
  set +e
  dotnet "$dll" $spec >> "$result" 2>&1
  status=$?
  set -e
  printf 'exit=%d\n' "$status" >> "$result"
done
cat "$result"
python3 check-receipt.py "$result"
printf 'Saved %s\n' "$result"
