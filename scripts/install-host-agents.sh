#!/usr/bin/bash
set -euo pipefail

alloy_version=1.22.0
bouncer_version=0.0.38
case "$(rpm --eval '%{_arch}')" in
  x86_64)
    arch=amd64
    alloy_sha=6b1ee219bee3b1b4ebe55292df2de35abd009159cf7abcb434fedc94158834bd
    bouncer_sha=3cb7ca302438ede690849218d585dee6cbba7915982f79f3dd45024a9eced31e
    ;;
  aarch64)
    arch=arm64
    alloy_sha=6edad67588d6aada7711572f75aec9187f26d1574fe2c5552e3ce30ea9381408
    bouncer_sha=5da2f17c05d042748fbc8eed9b8c3dfaeeac571c81b087a600fa2ba226c2116c
    ;;
  *)
    printf 'The host-agent releases are pinned for amd64 and arm64.\n' >&2
    exit 1
    ;;
esac

scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
alloy="alloy-$alloy_version-1.$arch.rpm"
bouncer="crowdsec-firewall-bouncer-linux-$arch.tgz"
curl -fsSL --retry 3 "https://github.com/grafana/alloy/releases/download/v$alloy_version/$alloy" \
  -o "$scratch/$alloy"
curl -fsSL --retry 3 "https://github.com/crowdsecurity/cs-firewall-bouncer/releases/download/v$bouncer_version/$bouncer" \
  -o "$scratch/$bouncer"
printf '%s  %s\n' "$alloy_sha" "$scratch/$alloy" "$bouncer_sha" "$scratch/$bouncer" | sha256sum --check

dnf -y install "$@" "$scratch/$alloy"
member="crowdsec-firewall-bouncer-v$bouncer_version/crowdsec-firewall-bouncer"
tar -xzf "$scratch/$bouncer" -C "$scratch" "$member"
install -m 0755 "$scratch/$member" /usr/bin/crowdsec-firewall-bouncer
