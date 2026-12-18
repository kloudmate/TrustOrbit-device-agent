// Package packaging tests the rules that the macOS launchd jobs hold.
package packaging

import (
	"os"
	"strings"
	"testing"
)

func job(t *testing.T, name string) string {
	t.Helper()
	text, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(string(text)), "")
}

// A quit of the menu ends the user part with success, so launchd starts it again only at the next
// login. The service is a job of its own, which a quit of the menu never stops.
func TestQuitLastsUntilTheNextLogin(t *testing.T) {
	const restartAfterAFault = "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>"
	user := job(t, "com.kloudmate.trustorbit.agent.user.plist")
	if !strings.Contains(user, "<key>RunAtLoad</key><true/>") || !strings.Contains(user, restartAfterAFault) {
		t.Error("the user part does not start at each login and stay quit until the next one")
	}
	service := job(t, "com.kloudmate.trustorbit.agent.plist")
	if !strings.Contains(service, "<key>RunAtLoad</key><true/>") || !strings.Contains(service, restartAfterAFault) {
		t.Error("the service does not start at boot and restart after a fault")
	}
}
