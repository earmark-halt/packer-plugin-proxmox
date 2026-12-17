#!/usr/bin/env bash
set -euo pipefail
export CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
module=github.com/hashicorp/packer-plugin-proxmox
version=0.1.0
out=${1:?Pass an output directory}
mkdir -p "$out"
test "$(go env GOVERSION)" = go1.25.11
go mod verify
for target in darwin_arm64 linux_amd64 linux_arm64 darwin_amd64; do
  export GOOS=${target%_*} GOARCH=${target#*_}
  binary="packer-plugin-proxmox_v${version}_x5.0_${target}"
  echo "Building $binary"
  go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags="-s -w -X $module/version.Version=$version -X $module/version.VersionPrerelease=" \
    -o "$out/$binary" .
done
