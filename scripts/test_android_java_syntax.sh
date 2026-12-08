#!/usr/bin/env bash
# Compile-check the Android call classes that are pure Java (no Android SDK types).
#
# The Gradle/Android build needs the SDK, NDK and the generated JNI library, none of
# which exist in this environment. This gate still catches real Java errors —
# signatures, generics, braces, missing methods — in the shared-core adapters and
# the reconnect driver, which are exactly the files the call protocol depends on.
# Two tiny stubs stand in for the Android/platform surface those files touch
# (a secure-random helper and the monotonic clock); they are compiled into a temp
# directory only and are never shipped.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/apps/android/app/src/main/java/io/serein/chat"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if ! javac -version >/dev/null 2>&1; then
  echo "javac is unavailable; skipping the pure-Java Android compile gate." >&2
  exit 0
fi

mkdir -p "$TMP/stubs/io/serein/chat" "$TMP/stubs/android/os" "$TMP/stubs/android/content" "$TMP/classes"
# The wake-up receiver is real Java apart from three platform classes; the stubs below let it be
# compiled *and exercised* here rather than only parsed.
cat > "$TMP/stubs/android/content/BroadcastReceiver.java" <<'JAVA'
package android.content;
/** Compile-only stub: the real receiver base class is supplied by the Android platform. */
public abstract class BroadcastReceiver {
    public abstract void onReceive(Context context, Intent intent);
}
JAVA
cat > "$TMP/stubs/android/content/SharedPreferences.java" <<'JAVA'
package android.content;
/** Compile-only stub of the preferences surface the registration helper uses. */
public interface SharedPreferences {
    String getString(String key, String fallback);
    boolean getBoolean(String key, boolean fallback);
    Editor edit();
    interface Editor {
        Editor putString(String key, String value);
        Editor remove(String key);
        void apply();
    }
}
JAVA
cat > "$TMP/stubs/android/content/Context.java" <<'JAVA'
package android.content;
import android.content.pm.PackageManager;
public class Context {
    public static final int MODE_PRIVATE = 0;
    public Context getApplicationContext() { return this; }
    public String getPackageName() { return "io.serein.chat"; }
    public PackageManager getPackageManager() { return null; }
    public SharedPreferences getSharedPreferences(String name, int mode) { return null; }
    public void sendBroadcast(Intent intent) { }
}
JAVA
mkdir -p "$TMP/stubs/android/content/pm"
cat > "$TMP/stubs/android/content/pm/ResolveInfo.java" <<'JAVA'
package android.content.pm;
public class ResolveInfo { public ActivityInfo activityInfo; }
JAVA
cat > "$TMP/stubs/android/content/pm/ActivityInfo.java" <<'JAVA'
package android.content.pm;
public class ActivityInfo { public String packageName; }
JAVA
cat > "$TMP/stubs/android/content/pm/PackageManager.java" <<'JAVA'
package android.content.pm;
import android.content.Intent;
import java.util.List;
public class PackageManager {
    public List<ResolveInfo> queryBroadcastReceivers(Intent intent, int flags) { return null; }
}
JAVA
cat > "$TMP/stubs/android/content/Intent.java" <<'JAVA'
package android.content;
public class Intent {
    public Intent() { }
    public Intent(String action) { }
    public String getAction() { return null; }
    public byte[] getByteArrayExtra(String key) { return null; }
    public String getStringExtra(String key) { return null; }
    public Intent setPackage(String name) { return this; }
    public Intent putExtra(String key, String value) { return this; }
}
JAVA
cat > "$TMP/stubs/io/serein/chat/SereinDeviceCrypto.java" <<'JAVA'
package io.serein.chat;
/** Compile-only stub: the real class needs android.content/android.util/org.json. */
final class SereinDeviceCrypto {
    static void secureRandomBytes(byte[] out) { new java.security.SecureRandom().nextBytes(out); }
}
JAVA
cat > "$TMP/stubs/android/os/SystemClock.java" <<'JAVA'
package android.os;
/** Compile-only stub: the real device clock is supplied by the Android platform. */
public final class SystemClock {
    public static long elapsedRealtime() { return System.nanoTime() / 1_000_000L; }
}
JAVA

# The ringer is stubbed too: the receiver's only job is to hand it a nonce, and the stale
# "no background push service yet" comment in SereinNotifications is what this round replaced.
# The registration helper is compiled for real, against the stubs below: a stub of it would
# hide exactly the signature drift a compile gate exists to catch.
cat > "$TMP/stubs/io/serein/chat/SereinCallRinger.java" <<'JAVA'
package io.serein.chat;
import android.content.Context;
/** Compile-only stub: the real ringer needs the notification and audio services. */
final class SereinCallRinger { static void onWakeUp(Context context, String nonceB64) { } }
JAVA

javac -encoding UTF-8 -Xlint:all -Werror -d "$TMP/classes" \
  "$TMP/stubs/android/os/SystemClock.java" \
  "$TMP/stubs/android/content/BroadcastReceiver.java" \
  "$TMP/stubs/android/content/Context.java" \
  "$TMP/stubs/android/content/Intent.java" \
  "$TMP/stubs/android/content/SharedPreferences.java" \
  "$TMP/stubs/android/content/pm/ResolveInfo.java" \
  "$TMP/stubs/android/content/pm/ActivityInfo.java" \
  "$TMP/stubs/android/content/pm/PackageManager.java" \
  "$TMP/stubs/io/serein/chat/SereinCallRinger.java" \
  "$TMP/stubs/io/serein/chat/SereinDeviceCrypto.java" \
  "$SRC/SereinCoreNative.java" \
  "$SRC/SereinCallAudioProfile.java" \
  "$SRC/SereinCallRejoinDriver.java" \
  "$SRC/SereinCallReconnectWindow.java"

echo "Pure-Java Android call classes compile cleanly (shared-core adapters + reconnect driver)."

# The receiver's decisions, exercised: envelope shape, nonce encoding, registration body.
javac -encoding UTF-8 -cp "$TMP/classes" -d "$TMP/classes" \
  "$SRC/SereinRingReceiver.java" "$SRC/SereinRingClaim.java" "$SRC/SereinPushRegistration.java" \
  "$ROOT/scripts/java/RingReceiverCheck.java"
java -cp "$TMP/classes" RingReceiverCheck

# Prove the gate checked what it claims to: the real registration helper must be in the classes
# directory. A gate that silently skipped a file is worse than no gate.
if [ ! -f "$TMP/classes/io/serein/chat/SereinPushRegistration.class" ]; then
  echo "the registration helper was not compiled; the wake-up gate is incomplete." >&2
  exit 1
fi

# Second gate: every Android source file must at least parse. Activity/controller code
# needs the Android SDK to resolve, but a parser catches the mistakes a source-only
# review misses (unbalanced braces, bad lambdas, malformed generics) with no SDK.
mkdir -p "$TMP/parse"
javac -encoding UTF-8 -d "$TMP/parse" "$ROOT/scripts/java/ParseCheck.java"
mapfile -t ALL_SOURCES < <(find "$SRC" -name '*.java' | sort)
java -cp "$TMP/parse" ParseCheck "${ALL_SOURCES[@]}"

# Prove ParseCheck rejects duplicate method declarations within the same class.
cat > "$TMP/parse/DuplicateMethodSample.java" <<'JAVA'
final class DuplicateMethodSample {
    protected void onResume() { }
    protected void onResume() { }
}
JAVA
if java -cp "$TMP/parse" ParseCheck "$TMP/parse/DuplicateMethodSample.java" >/dev/null 2>&1; then
  echo "ParseCheck failed to reject duplicate method declaration." >&2
  exit 1
fi
