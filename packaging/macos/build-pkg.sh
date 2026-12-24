#!/bin/sh
# Builds TrustOrbitAgent-<version>.pkg on a Mac, for Apple silicon and Intel in one package.
#
# Inputs, from the environment:
#   VERSION      the agent version, such as 0.1.0
#   API_ORIGIN   the API origin of the region, such as https://api.example.test
#   APP_ORIGIN   the web app origin of the region
#   TEAM_ID, APPLICATION_IDENTITY, INSTALLER_IDENTITY
#                the Developer ID of a release. Without them the build is a test build, signed
#                ad hoc with the hardened runtime, and the signer rules name that test identity.
#
# The package lands in dist/.
set -eu

: "${VERSION:?set VERSION}" "${API_ORIGIN:?set API_ORIGIN}" "${APP_ORIGIN:?set APP_ORIGIN}"
# The case refuses a line break, so grep sees one line.
case "$VERSION" in
*[!0-9.]* | "") echo "VERSION must be three numbers of 1 to 4 digits, such as 0.1.0" >&2; exit 1 ;;
esac
if ! printf '%s\n' "$VERSION" | /usr/bin/grep -Eq '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$'; then
	echo "VERSION must be three numbers of 1 to 4 digits, such as 0.1.0" >&2
	exit 1
fi

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/packaging/macos"
WORK=$(/usr/bin/mktemp -d)
trap '/bin/rm -rf "$WORK"' EXIT
DIST="$ROOT/dist"
MODULE=github.com/kloudmate/trustorbit-device-agent

USER_ID=com.kloudmate.trustorbit.agent.user
SERVICE_ID=com.kloudmate.trustorbit.agent
TEAM_ID=${TEAM_ID:-}
if [ -n "$TEAM_ID" ]; then
	: "${APPLICATION_IDENTITY:?set APPLICATION_IDENTITY}" "${INSTALLER_IDENTITY:?set INSTALLER_IDENTITY}"
	SIGN_AS=$APPLICATION_IDENTITY
	ANCHOR="anchor apple generic and certificate leaf[subject.OU] = \"$TEAM_ID\" and "
else
	SIGN_AS=-
	ANCHOR=
fi
USER_SIGNER="${ANCHOR}identifier \"$USER_ID\""
SERVICE_SIGNER="${ANCHOR}identifier \"$SERVICE_ID\""

LDFLAGS="-s -w \
-X '$MODULE/internal/report.AgentVersion=$VERSION' \
-X '$MODULE/internal/region.usAPIOrigin=$API_ORIGIN' \
-X '$MODULE/internal/region.usAppOrigin=$APP_ORIGIN' \
-X '$MODULE/internal/channel.userPartSigner=$USER_SIGNER' \
-X '$MODULE/internal/channel.serviceSigner=$SERVICE_SIGNER'"

for arch in arm64 amd64; do
	clang_arch=$arch
	[ "$arch" = amd64 ] && clang_arch=x86_64
	for cmd in agent agentd; do
		(cd "$ROOT" && CGO_ENABLED=1 GOOS=darwin GOARCH=$arch CC="clang -arch $clang_arch" \
			CGO_CFLAGS="-mmacosx-version-min=13.0" CGO_LDFLAGS="-mmacosx-version-min=13.0" \
			go build -trimpath -ldflags "$LDFLAGS" -o "$WORK/$cmd-$arch" "./cmd/$cmd")
	done
done

APP="$WORK/root/Applications/TrustOrbit Agent.app"
/bin/mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers" "$WORK/root/Library/LaunchDaemons" "$WORK/root/Library/LaunchAgents"
/usr/bin/lipo -create -output "$APP/Contents/MacOS/TrustOrbit Agent" "$WORK/agent-arm64" "$WORK/agent-amd64"
/usr/bin/lipo -create -output "$APP/Contents/Helpers/TrustOrbit Agent Service" "$WORK/agentd-arm64" "$WORK/agentd-amd64"
/usr/bin/sed "s/@VERSION@/$VERSION/g" "$HERE/Info.plist" >"$APP/Contents/Info.plist"
/bin/cp "$HERE/$SERVICE_ID.plist" "$WORK/root/Library/LaunchDaemons/"
/bin/cp "$HERE/$USER_ID.plist" "$WORK/root/Library/LaunchAgents/"
/bin/chmod 0755 "$APP/Contents/MacOS/TrustOrbit Agent" "$APP/Contents/Helpers/TrustOrbit Agent Service"
/bin/chmod 0644 "$APP/Contents/Info.plist" "$WORK/root/Library/LaunchDaemons/$SERVICE_ID.plist" "$WORK/root/Library/LaunchAgents/$USER_ID.plist"

# The helper is signed first, as the signature of the app seals it.
TIMESTAMP=--timestamp=none
[ -n "$TEAM_ID" ] && TIMESTAMP=--timestamp
/usr/bin/codesign --force --sign "$SIGN_AS" --options runtime $TIMESTAMP --identifier "$SERVICE_ID" \
	--entitlements "$HERE/entitlements.plist" "$APP/Contents/Helpers/TrustOrbit Agent Service"
/usr/bin/codesign --force --sign "$SIGN_AS" --options runtime $TIMESTAMP --identifier "$USER_ID" \
	--entitlements "$HERE/entitlements.plist" "$APP"
/usr/bin/codesign --verify --strict --deep "$APP"

/usr/bin/pkgbuild --root "$WORK/root" --identifier "$SERVICE_ID" --version "$VERSION" \
	--scripts "$HERE/scripts" --ownership recommended --install-location / "$WORK/agent.pkg"
/usr/bin/sed "s/@VERSION@/$VERSION/g" "$HERE/Distribution.xml" >"$WORK/Distribution.xml"
/bin/mkdir -p "$DIST"
OUT="$DIST/TrustOrbitAgent-$VERSION.pkg"
if [ -n "$TEAM_ID" ]; then
	/usr/bin/productbuild --distribution "$WORK/Distribution.xml" --package-path "$WORK" \
		--sign "$INSTALLER_IDENTITY" --timestamp "$OUT"
else
	/usr/bin/productbuild --distribution "$WORK/Distribution.xml" --package-path "$WORK" "$OUT"
fi
echo "$OUT"
