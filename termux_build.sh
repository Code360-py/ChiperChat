#!/data/data/com.termux/files/usr/bin/bash
# ==============================================================================
# CipherChat — Pure Java Termux APK Build Script (Zero Gradle Required)
# Prerequisites in Termux:
#   pkg install openjdk-17 aapt2 d8 apksigner zipalign
#   Set ANDROID_JAR=/path/to/android.jar (e.g. $PREFIX/share/aapt2/android.jar)
# ==============================================================================
set -euo pipefail

APP_DIR="app/src/main"
BUILD_DIR="termux_build"
GEN_DIR="$BUILD_DIR/gen"
OBJ_DIR="$BUILD_DIR/obj"
BIN_DIR="$BUILD_DIR/bin"
ANDROID_JAR="${ANDROID_JAR:-$PREFIX/share/aapt2/android.jar}"
APP_ID="com.aistudio.cipherchat.vqkzrm"

if [ ! -f "$ANDROID_JAR" ]; then
  echo "Error: android.jar not found at $ANDROID_JAR"
  echo "Set ANDROID_JAR=/path/to/android-34/android.jar and re-run."
  exit 1
fi

rm -rf "$BUILD_DIR"
mkdir -p "$GEN_DIR/com/example" "$OBJ_DIR" "$BIN_DIR"

# 1. Load optional .env secrets for BuildConfig.java generation
GITHUB_TOKEN="MY_GITHUB_TOKEN"
GITHUB_OWNER="MY_GITHUB_OWNER"
GITHUB_REPO="MY_GITHUB_REPO"
GITHUB_BRANCH="main"
APP_DOWNLOAD_URL="https://cipherchat.app/download"
if [ -f ".env" ]; then
  while IFS='=' read -r k v; do
    [[ -z "$k" || "$k" == \#* ]] && continue
    v="${v%\"}"
    v="${v#\"}"
    case "$k" in
      GITHUB_TOKEN)     GITHUB_TOKEN="$v" ;;
      GITHUB_OWNER)     GITHUB_OWNER="$v" ;;
      GITHUB_REPO)      GITHUB_REPO="$v" ;;
      GITHUB_BRANCH)    GITHUB_BRANCH="$v" ;;
      APP_DOWNLOAD_URL) APP_DOWNLOAD_URL="$v" ;;
    esac
  done < ".env"
fi

cat > "$GEN_DIR/com/example/BuildConfig.java" <<EOF
package com.example;
public final class BuildConfig {
    public static final boolean DEBUG = true;
    public static final String APPLICATION_ID = "$APP_ID";
    public static final String GITHUB_TOKEN = "$GITHUB_TOKEN";
    public static final String GITHUB_OWNER = "$GITHUB_OWNER";
    public static final String GITHUB_REPO = "$GITHUB_REPO";
    public static final String GITHUB_BRANCH = "$GITHUB_BRANCH";
    public static final String APP_DOWNLOAD_URL = "$APP_DOWNLOAD_URL";
}
EOF

echo "[1/5] Compiling Android resources with aapt2..."
# AGP 8+ forbids 'package' in source AndroidManifest.xml, while standalone aapt2 requires it.
sed 's/<manifest /<manifest package="com.example" /' "$APP_DIR/AndroidManifest.xml" > "$BUILD_DIR/AndroidManifest.xml"
aapt2 compile --dir "$APP_DIR/res" -o "$BUILD_DIR/res.zip"
aapt2 link \
  -o "$BIN_DIR/unaligned.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$BUILD_DIR/AndroidManifest.xml" \
  -A "$APP_DIR/assets" \
  --java "$GEN_DIR" \
  --rename-manifest-package "$APP_ID" \
  --min-sdk-version 24 \
  --target-sdk-version 35 \
  "$BUILD_DIR/res.zip"

echo "[2/5] Compiling pure Java sources..."
JAVA_FILES=$(find "$APP_DIR/java" "$GEN_DIR" -name "*.java")
javac -source 11 -target 11 -classpath "$ANDROID_JAR" -d "$OBJ_DIR" $JAVA_FILES

echo "[3/5] Converting bytecode to DEX with d8..."
CLASS_FILES=$(find "$OBJ_DIR" -name "*.class")
d8 --min-api 24 --lib "$ANDROID_JAR" --output "$BIN_DIR" $CLASS_FILES

echo "[4/5] Packaging classes.dex into APK..."
(cd "$BIN_DIR" && zip -u unaligned.apk classes.dex)
zipalign -f 4 "$BIN_DIR/unaligned.apk" "$BIN_DIR/CipherChat-aligned.apk"

echo "[5/5] Signing APK..."
KEYSTORE="$BUILD_DIR/debug.keystore"
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -v -keystore "$KEYSTORE" -storepass android \
    -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 \
    -validity 10000 -dname "CN=CipherChat,O=Termux,C=US"
fi
apksigner sign --ks "$KEYSTORE" --ks-pass pass:android \
  --out "$BIN_DIR/CipherChat-debug.apk" "$BIN_DIR/CipherChat-aligned.apk"

echo "Build complete: $BIN_DIR/CipherChat-debug.apk"
