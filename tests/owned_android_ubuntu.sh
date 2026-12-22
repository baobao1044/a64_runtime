#!/usr/bin/env bash
# Wave 19: exercise one unmodified owned fixture on a fresh, unprivileged Android AVD.
set -euo pipefail
umask 077

apk_artifact=17462832469
apk_run=50858470631
pin=0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9
api=35
package="system-images;android-$api;default;x86_64"
mode=${1:-}
case "$mode" in preflight|reference) ;; *) exit 2 ;; esac

out="$PWD/android-proof"
mkdir -p "$out"
report="$out/host.txt"
note() { printf '%s\n' "$1" | tee -a "$report"; }
block() { note "status=BLOCKED:$1"; exit 1; }
scratch=$(mktemp -d "${RUNNER_TEMP:-/tmp}/owned-android.XXXXXXXX")
pid=
cleanup() {
  if [[ -n "$pid" ]]; then
    if [[ $(timeout 5s "$adb" -s emulator-5554 emu avd name 2>/dev/null | head -n1 || true) == owned_settings_reference ]]; then
      timeout 10s "$adb" -s emulator-5554 emu kill >/dev/null 2>&1 || true
    fi
    kill "$pid" 2>/dev/null || true
    for ((wait_attempt=0; wait_attempt<10; wait_attempt++)); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.3
    done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT

sdk=${ANDROID_HOME:-}
manager="$sdk/cmdline-tools/latest/bin/sdkmanager"
adb="$sdk/platform-tools/adb"
emulator="$sdk/emulator/emulator"
avdmanager="$sdk/cmdline-tools/latest/bin/avdmanager"
image="$sdk/system-images/android-$api/default/x86_64"

license_manifest() {
  if [[ -d "$sdk/licenses" ]]; then
    ( cd "$sdk/licenses"; find . -type f -print0 | sort -z | xargs -0 -r sha256sum )
  fi
}
installed() {
  [[ -x "$emulator" && -s "$image/system.img" && -r "$image/source.properties" ]] &&
    grep -qx 'AndroidVersion.ApiLevel=35' "$image/source.properties" &&
    grep -qx 'SystemImage.Abi=x86_64' "$image/source.properties" &&
    grep -qx 'SystemImage.TagId=default' "$image/source.properties"
}

if [[ "$mode" == preflight ]]; then
  : > "$report"
  arch=$(uname -m)
  [[ "$arch" == x86_64 ]] || block wrong_host_architecture
  note 'host_arch=x86_64'
  version=${ImageVersion:-unknown}
  [[ "$version" =~ ^[[:alnum:]._-]{1,40}$ ]] || version=unknown
  note "github_runner_image_version=$version"
  note "system_image_candidate=$package"
  [[ -x "$manager" ]] && note 'sdkmanager_preinstalled=true' || note 'sdkmanager_preinstalled=false'
  [[ -x "$adb" ]] && note 'adb_preinstalled=true' || note 'adb_preinstalled=false'
  [[ -x "$emulator" ]] && note 'emulator_preinstalled=true' || note 'emulator_preinstalled=false'
  [[ -s "$image/system.img" ]] && note 'aosp_image_preinstalled=true' || note 'aosp_image_preinstalled=false'
  [[ -c /dev/kvm ]] || block kvm_device_absent
  note "kvm_character_device_mode=$(stat -c '%a' /dev/kvm)"
  getent group kvm >/dev/null && [[ " $(id -nG) " == *' kvm '* ]] &&
    note 'job_in_kvm_group=true' || note 'job_in_kvm_group=false'
  [[ -r /dev/kvm && -w /dev/kvm ]] || block kvm_device_not_accessible_to_unprivileged_job
  note 'job_can_read_write_kvm=true'
  [[ -x "$manager" && -x "$adb" && -x "$avdmanager" ]] || block android_sdk_tools_missing
  license_manifest > "$scratch/license.before"
  if ! installed; then
    [[ -s "$scratch/license.before" ]] || block existing_sdk_license_records_absent
    timeout 120 "$manager" --sdk_root="$sdk" --list --channel=0 </dev/null > "$scratch/list" 2>&1 ||
      block sdk_catalog_unavailable
    grep -Fq "$package " "$scratch/list" || block exact_aosp_image_not_in_stable_sdk_catalog
    # Open no prompt. SDK manager may use only already accepted licenses provided by the runner.
    rc=0
    timeout 360 "$manager" --sdk_root="$sdk" --install emulator "$package" --channel=0 \
      </dev/null > "$scratch/install" 2>&1 || rc=$?
    license_manifest > "$scratch/license.after"
    cmp -s "$scratch/license.before" "$scratch/license.after" || block sdk_license_records_changed
    note 'sdk_license_records_unchanged=true'
    if grep -qiE 'not accepted|accept.*license|license.*not.*agree' "$scratch/install"; then
      block sdk_license_not_preaccepted
    fi
    [[ "$rc" -eq 0 ]] || block official_sdk_install_failed_or_timed_out
    installed || block exact_image_or_emulator_not_installed
    note 'sdk_package_origin=official-stable-catalog-existing-licenses'
  else
    note 'sdk_package_origin=runner-preinstalled'
  fi
  revision=$(sed -n 's/^Pkg.Revision=\([0-9.]*\)$/\1/p' "$image/source.properties")
  [[ "$revision" =~ ^[0-9]+([.][0-9]+)*$ ]] || block sdk_image_revision_missing
  note "aosp_image_revision=$revision"
  timeout 15 "$emulator" -accel-check > "$scratch/kvm-check" 2>&1 &&
    grep -Eiq 'KVM.*installed and usable' "$scratch/kvm-check" || block emulator_cannot_use_kvm
  note 'emulator_reports_kvm_usable=true'
  note 'status=RUNNER_READY'
  exit
fi

[[ -f "$report" ]] && grep -qx 'status=RUNNER_READY' "$report" || block reference_requires_verified_preflight
[[ "$#" -eq 2 ]] || exit 2
apk_path=$(realpath -e -- "$2")
[[ $(stat -c '%s' -- "$apk_path") -eq 10359 ]] || block fixture_size_mismatch
[[ $(sha256sum -- "$apk_path" | cut -d' ' -f1) == "$pin" ]] || block fixture_hash_mismatch
[[ $(cat "$(dirname -- "$apk_path")/SHA256SUMS") == "$pin  settings-summary.apk" ]] ||
  block fixture_original_artifact_digest_manifest_mismatch
note "apk_artifact=$apk_artifact"
note "apk_run=$apk_run"
note "apk_sha256=$pin"

export ANDROID_AVD_HOME="$scratch/avd"
mkdir -p "$ANDROID_AVD_HOME"
# Runner-local adb only. No custom server, adb root, or system settings changes.
unset ADB_SERVER_SOCKET ANDROID_ADB_SERVER_ADDRESS ANDROID_ADB_SERVER_PORT ADB_SERVER_PORT ADB_VENDOR_KEYS
printf 'no\n' | timeout 60 "$avdmanager" create avd --name owned_settings_reference \
  --package "$package" --device pixel_6 > "$scratch/avd-create" 2>&1 || block avd_create_failed
timeout 10 "$adb" start-server > "$scratch/adb-server" 2>&1 || block adb_start_failed
timeout 10 "$adb" devices > "$scratch/devices" 2>/dev/null || block adb_inventory_failed
if tail -n +2 "$scratch/devices" | grep -q '[^[:space:]]'; then
  block clean_emulator_runner_required
fi
"$emulator" -avd owned_settings_reference -port 5554 -accel on -gpu swiftshader \
  -no-window -no-audio -no-snapshot -no-boot-anim -memory 2048 -cores 2 \
  > "$scratch/emulator" 2>&1 &
pid=$!
booted=
for ((n=0; n<90; n++)); do
  kill -0 "$pid" 2>/dev/null || block emulator_exited_before_boot
  if [[ $(timeout 5 "$adb" -s emulator-5554 shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true) == 1 ]]; then
    booted=1
    break
  fi
  sleep 2
done
[[ "$booted" == 1 ]] || block emulator_boot_timed_out
installed_api=$(timeout 5 "$adb" -s emulator-5554 shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\r')
abi=$(timeout 5 "$adb" -s emulator-5554 shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r')
[[ "$installed_api" == "$api" && "$abi" == x86_64 ]] || block wrong_emulator_api_or_abi
note "booted_android_api=$installed_api"
note "booted_android_abi=$abi"
note 'status=ANDROID_BOOTED'

if ! timeout 240 python3 -B tests/owned_android_reference.py --adb "$adb" --serial emulator-5554 \
    --apk "$apk_path" --out "$out/reference.json"; then
  note 'status=FAILED:owned_apk_reference_sequence'
  exit 1
fi
[[ $(sha256sum -- "$apk_path" | cut -d' ' -f1) == "$pin" ]] || block fixture_changed_during_reference
note 'status=REFERENCE_PASS'
