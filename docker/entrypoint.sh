#!/usr/bin/env bash
# Start pcscd, wait for it to come up, then run signerd as an unprivileged
# user. PID 1 waits on both children so a dead pcscd (or signerd) exits the
# container and the restart policy can recover. One pcscd owns the token;
# never run a second one (in the container or on the host).
#
# Before pcscd starts, republish USB device nodes that Docker mounted from a
# udev symlink (for example /dev/yubikey) at the /dev/bus/usb/BBB/DDD path
# libusb opens.
set -euo pipefail

# USB device nodes use char major 189 (Documentation/admin-guide/devices.rst):
# minor = (bus-1)*128 + (dev-1), path /dev/bus/usb/BBB/DDD.
usb_char_major=189

# usb_bus_dev_from_minor MINOR prints "BUS DEV" as decimal integers.
usb_bus_dev_from_minor() {
  local minor=$1
  printf '%d %d\n' "$((minor / 128 + 1))" "$((minor % 128 + 1))"
}

# link_usbfs_node NODE symlinks /dev/bus/usb/BBB/DDD at the usbfs path libusb
# opens. Docker --device of a udev symlink (for example /dev/yubikey) bind-
# mounts the node at that symlink path and does not create the bus path, so
# pcscd fails with LIBUSB_ERROR_NO_DEVICE and osslsigncode cannot see slots.
link_usbfs_node() {
  local node=$1 major minor bus dev dest

  [ -c "$node" ] || return 0
  [ -L "$node" ] && return 0

  major=$(stat -c '%t' "$node")
  minor=$(stat -c '%T' "$node")
  major=$((16#$major))
  minor=$((16#$minor))
  [ "$major" -eq "$usb_char_major" ] || return 0

  read -r bus dev < <(usb_bus_dev_from_minor "$minor")
  dest=$(printf '/dev/bus/usb/%03d/%03d' "$bus" "$dev")
  if [ -e "$dest" ]; then
    return 0
  fi

  mkdir -p "$(dirname "$dest")"
  ln -sfn "$node" "$dest"
  echo "usbfs: ${dest} -> ${node}"
}

# expose_passed_usb_devices republishes USB device nodes that Docker mounted
# directly under /dev. Nodes already at /dev/bus/usb/BBB/DDD are left alone.
expose_passed_usb_devices() {
  local node
  for node in /dev/*; do
    [ -e "$node" ] || continue
    link_usbfs_node "$node"
  done
}

main() {
  if [ -z "${SIGNERD_PKCS11_MODULE:-}" ] || [ ! -e "${SIGNERD_PKCS11_MODULE}" ]; then
    found="$(dpkg -L ykcs11 2>/dev/null | grep -m1 'libykcs11\.so$' || true)"
    if [ -n "${found}" ]; then
      export SIGNERD_PKCS11_MODULE="${found}"
    fi
  fi

  if ! command -v setpriv >/dev/null || ! getent passwd signerd >/dev/null; then
    echo "FATAL: cannot drop privileges (need setpriv and a signerd user)" >&2
    exit 1
  fi

  # Compose file secrets keep the host UID and mode. Copy so the unprivileged
  # daemon can read the PIN after we drop root.
  if [ -n "${SIGNERD_PIN_FILE:-}" ] && [ -e "${SIGNERD_PIN_FILE}" ]; then
    mkdir -p /run/signerd
    install -m 0400 -o signerd -g signerd "${SIGNERD_PIN_FILE}" /run/signerd/pin
    export SIGNERD_PIN_FILE=/run/signerd/pin
  fi

  expose_passed_usb_devices

  pcscd --foreground &
  pcscd_pid=$!

  # Wait for pcscd to enumerate the CCID reader. Without its socket every sign
  # request would fail with a confusing PKCS#11 error, so refuse to start.
  for _ in $(seq 1 20); do
    [ -S /run/pcscd/pcscd.comm ] && break
    sleep 0.5
  done

  if [ ! -S /run/pcscd/pcscd.comm ]; then
    echo "FATAL: pcscd socket never appeared at /run/pcscd/pcscd.comm" >&2
    exit 1
  fi

  setpriv --reuid=signerd --regid=signerd --init-groups --inh-caps=-all -- \
    /usr/local/bin/signerd "$@" &
  signerd_pid=$!

  term() {
    kill -TERM "$signerd_pid" "$pcscd_pid" 2>/dev/null || true
  }
  trap term TERM INT

  # Exit when either child dies so Docker can restart the container.
  # set -e would otherwise abort on a nonzero wait and skip signaling the
  # child that is still running.
  status=0
  wait -n "$pcscd_pid" "$signerd_pid" || status=$?
  term
  wait || true
  exit "$status"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
