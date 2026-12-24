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

// System Settings lists each job by the app it belongs to, or by its program file when the build has
// no team ID. So each job names the app, and runs a program whose file name a person recognizes.
func TestLoginItemsNameTheProduct(t *testing.T) {
	const app = "/Applications/TrustOrbit Agent.app/Contents/"
	build, err := os.ReadFile("build-pkg.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(job(t, "Info.plist"), "<key>CFBundleExecutable</key><string>TrustOrbitAgent</string>") {
		t.Error("the app does not name its program")
	}
	// The service refuses a menu that runs from any other path.
	channel, err := os.ReadFile("../../internal/channel/channel_darwin.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(channel), "UserPartPath = \""+app+"MacOS/TrustOrbit Agent\"") {
		t.Error("the service does not accept the program of the menu")
	}
	for name, program := range map[string]string{
		"com.kloudmate.trustorbit.agent.user.plist": "MacOS/TrustOrbit Agent",
		"com.kloudmate.trustorbit.agent.plist":      "Helpers/TrustOrbit Agent Service",
	} {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(text), "<string>"+app+program+"</string>") {
			t.Errorf("%s does not run %s", name, program)
		}
		if !strings.Contains(string(build), "-output \"$APP/Contents/"+program+"\"") {
			t.Errorf("the build does not make %s", program)
		}
		if !strings.Contains(job(t, name), "<key>AssociatedBundleIdentifiers</key><string>com.kloudmate.trustorbit.agent.user</string>") {
			t.Errorf("%s does not name the app it belongs to", name)
		}
	}
}
