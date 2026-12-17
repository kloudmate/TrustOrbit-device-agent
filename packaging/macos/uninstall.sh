#!/bin/sh
# Removes the agent: the service, the user part, the plists, the channel folder and the token store.
# It needs administrator rights. The fallback device ID stays, so a reinstall keeps the laptop.
set -eu

if [ "$(/usr/bin/id -u)" -ne 0 ]; then
	echo "Run with sudo." >&2
	exit 1
fi

DAEMON_LABEL=com.kloudmate.trustorbit.agent
AGENT_LABEL=com.kloudmate.trustorbit.agent.user
KEYCHAIN=/Library/Keychains/System.keychain

# loaded reads the job list of a domain, as asking launchd for a missing label logs an error line.
loaded() {
	/bin/launchctl print "$1" 2>/dev/null | /usr/bin/grep -Eq "[[:space:]]$2\$"
}

for uid in $(/usr/bin/pgrep -x loginwindow | /usr/bin/xargs -n1 /bin/ps -o uid= -p 2>/dev/null); do
	if loaded "gui/$uid" "$AGENT_LABEL"; then
		/bin/launchctl bootout "gui/$uid/$AGENT_LABEL" || echo "The user part of uid $uid was not stopped; it ends at logout." >&2
	fi
done
if loaded system "$DAEMON_LABEL"; then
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
