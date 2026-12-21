#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
container=$(docker create technitium/dns-server:15.6.2@sha256:eb48ac5c135f4ab936b536f74f853d53e15ab39ef37fdbc9598a089b90d9f245)
trap 'docker rm "$container" >/dev/null; rm -rf "$work"' EXIT
mkdir -p "$work/TechnitiumLibrary/bin" "$work/src"
for lib in TechnitiumLibrary{,.Net,.ByteTree,.IO,.Security.OTP}; do
  docker cp "$container":/opt/technitium/dns/"$lib.dll" "$work/TechnitiumLibrary/bin/"
done
for project in DnsServerApp DnsServerCore DnsServerCore.ApplicationCommon DnsServerCore.HttpApi; do
  tar --exclude=bin --exclude=obj -cf - "$project" | tar -xf - -C "$work/src"
done
python3 homelab/externalize.py "$work/src/DnsServerCore"
dotnet publish "$work/src/DnsServerApp" -c Release -o "$work/out" -p:DebugType=None
docker build --network=none -f homelab/Dockerfile -t "${1:?image tag required}" "$work/out"
