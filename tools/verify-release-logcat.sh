#!/usr/bin/env bash
set -euo pipefail

# The emulator action runs each line of its script input in a separate shell.
if [[ ${ANDROID_SERIAL:-} != emulator-* ]]; then
    echo 'Set ANDROID_SERIAL to the dedicated CI emulator before running this test.' >&2
    exit 1
fi

app_package=io.github.xiangwang2000.dnsshield
for package in "$app_package.test" "$app_package"; do
    if adb shell pm path "$package" | grep -q '^package:'; then
        adb uninstall "$package"
    fi
done

keystore_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/dns-shield-release.XXXXXX")"
export KEYSTORE_PATH="$keystore_dir/ci-release.p12"
trap 'rm -f -- "$KEYSTORE_PATH"; rmdir -- "$keystore_dir"' EXIT
export STORE_PASSWORD="$(python -c 'import secrets; print(secrets.token_urlsafe(24))')"
export KEY_ALIAS=ci-release
export KEY_PASSWORD="$STORE_PASSWORD"

keytool -genkeypair -alias "$KEY_ALIAS" -keyalg RSA -keysize 2048 -validity 2 \
    -dname 'CN=DNS Shield CI Test' -storetype PKCS12 -keystore "$KEYSTORE_PATH" \
    -storepass:env STORE_PASSWORD -keypass:env KEY_PASSWORD -noprompt

./gradlew --no-daemon --console=plain -PandroidTestBuildType=release \
    :app:assembleRelease :app:assembleReleaseAndroidTest
release_apk=app/build/outputs/apk/release/app-release.apk
python tools/verify_release_apk_assets.py --apk "$release_apk"
adb install "$release_apk"
adb install app/build/outputs/apk/androidTest/release/app-release-androidTest.apk
adb shell cmd appops set --user current "$app_package" ACTIVATE_VPN allow

report_dir=app/build/outputs/androidTest-results/connected/release-logcat
mkdir -p "$report_dir"
report="$report_dir/instrumentation.txt"
adb shell -T am instrument -w -r \
    "$app_package.test/$app_package.service.ReleaseLogcatPrivacyInstrumentation" | tee "$report"

if ! grep -qx 'INSTRUMENTATION_STATUS_CODE: 0' "$report" ||
   ! grep -qx 'INSTRUMENTATION_CODE: -1' "$report" ||
   grep -q '^INSTRUMENTATION_STATUS_CODE: -' "$report"; then
    echo 'The Release Logcat privacy test did not pass.' >&2
    exit 1
fi
