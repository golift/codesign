#!/usr/bin/env bash
# Arithmetic for USB char minor 189. Does not start pcscd or touch /dev.
set -euo pipefail

# shellcheck source=entrypoint.sh
source "$(dirname "$0")/entrypoint.sh"

check() {
  local minor=$1 want=$2 got
  got=$(usb_bus_dev_from_minor "$minor")
  if [ "$got" != "$want" ]; then
    echo "minor ${minor}: got '${got}', want '${want}'" >&2
    exit 1
  fi
}

# devices.txt: minor 0 is bus 1 addr 1, minor 1 is bus 1 addr 2,
# minor 128 is bus 2 addr 1.
check 0 "1 1"
check 1 "1 2"
check 127 "1 128"
check 128 "2 1"
check 129 "2 2"

echo "usb minor mapping ok"
