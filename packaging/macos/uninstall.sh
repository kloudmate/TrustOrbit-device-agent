#!/bin/sh
# Removes the agent: the service, the user part, the plists, the channel folder and the token store.
# It needs administrator rights. The fallback seed of the hardware fingerprint stays, so a reinstall keeps the device.
set -eu

if [ "$(/usr/bin/id -u)" -ne 0 ]; then
	echo "Run with sudo." >&2
	exit 1
fi

DAEMON_LABEL=com.kloudmate.trustorbit.agent
AGENT_LABEL=com.kloudmate.trustorbit.agent.user
KEYCHAIN=/Library/Keychains/System.keychain

for uid in $(/usr/bin/pgrep -x loginwindow | /usr/bin/xargs -n1 /bin/ps -o uid= -p 2>/dev/null); do
	if /bin/launchctl print "gui/$uid/$AGENT_LABEL" >/dev/null 2>&1; then
		/bin/launchctl bootout "gui/$uid/$AGENT_LABEL" || echo "The user part of uid $uid was not stopped; it ends at logout." >&2
	fi
done
if /bin/launchctl print "system/$DAEMON_LABEL" >/dev/null 2>&1; then
	/bin/launchctl bootout "system/$DAEMON_LABEL" || echo "The service was not stopped; it ends at restart." >&2
fi

/bin/rm -f "/Library/LaunchDaemons/$DAEMON_LABEL.plist" "/Library/LaunchAgents/$AGENT_LABEL.plist"
/bin/rm -rf "/Applications/TrustOrbit Agent.app" "/var/run/$DAEMON_LABEL"
for item in device-token device-key; do
	if /usr/bin/security find-generic-password -s "$DAEMON_LABEL" -a "$item" "$KEYCHAIN" >/dev/null 2>&1; then
		/usr/bin/security delete-generic-password -s "$DAEMON_LABEL" -a "$item" "$KEYCHAIN" >/dev/null
	fi
done
if /usr/sbin/pkgutil --pkg-info "$DAEMON_LABEL" >/dev/null 2>&1; then
	/usr/sbin/pkgutil --forget "$DAEMON_LABEL" >/dev/null
fi
echo "TrustOrbit Agent removed."
