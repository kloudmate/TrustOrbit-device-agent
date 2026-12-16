package menu

import (
	"strings"
	"testing"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
)

const app = "https://app.example.test"

func shown(items []Item) map[ItemID]Item {
	m := map[ItemID]Item{}
	for _, item := range items {
		if item.Shown {
			m[item.ID] = item
		}
	}
	return m
}

// The agent offers no sign-out and no quit, in any state.
func TestNoSignOut(t *testing.T) {
	for _, status := range []*channel.Status{
		nil,
		{State: channel.StateNeedsSignIn},
		{State: channel.StateReporting, UpdateAvailable: true, OrganizationID: "org_2a3b4c5d6e7f8g"},
		{State: channel.StatePaused},
		{State: channel.StateOffline},
		{State: channel.StateClock},
	} {
		items := Items(Input{Status: status, AppOrigin: app, Zone: time.UTC})
		if len(items) != len(Order) {
			t.Fatalf("%d items", len(items))
		}
		for i, item := range items {
			if item.ID != Order[i] {
				t.Errorf("item %d is %s, want %s", i, item.ID, Order[i])
			}
			title := strings.ToLower(item.Title)
			for _, word := range []string{"sign out", "sign-out", "log out", "quit", "exit", "disconnect", "remove"} {
				if strings.Contains(title, word) {
					t.Errorf("item %q offers %s", item.Title, word)
				}
			}
		}
	}
}

// A report answer with a newer version makes the menu show Update available, which opens Your devices.
func TestUpdateAvailable(t *testing.T) {
	status := &channel.Status{State: channel.StateReporting, OrganizationID: "org_2a3b4c5d6e7f8g", LastReportAt: "2026-12-16T09:30:00Z"}
	if _, ok := shown(Items(Input{Status: status, AppOrigin: app, Zone: time.UTC}))[Update]; ok {
		t.Error("Update available without a newer version")
	}
	status.UpdateAvailable = true
	items := shown(Items(Input{Status: status, AppOrigin: app, Zone: time.UTC}))
	update, ok := items[Update]
	if !ok || update.URL != app+"/o/org_2a3b4c5d6e7f8g/devices/own" || !update.Clickable {
		t.Errorf("update item %+v", update)
	}
	if items[LastReport].Title != "Last report: Dec 16, 09:30" || items[LastReport].Clickable {
		t.Errorf("last report %+v", items[LastReport])
	}
	if items[State].Title != "Reporting" || items[State].Clickable {
		t.Errorf("state %+v", items[State])
	}
}

func TestSignInOnlyWhileItIsNeeded(t *testing.T) {
	for state, want := range map[string]bool{
		channel.StateNeedsSignIn: true, channel.StateReporting: false, channel.StatePaused: false, channel.StateOffline: false,
	} {
		_, ok := shown(Items(Input{Status: &channel.Status{State: state}, AppOrigin: app, Zone: time.UTC}))[SignIn]
		if ok != want {
			t.Errorf("%s: sign in shown %v", state, ok)
		}
	}
	if _, ok := shown(Items(Input{AppOrigin: app, Zone: time.UTC}))[SignIn]; ok {
		t.Error("sign in shown with no service")
	}
}

func TestStateLines(t *testing.T) {
	cases := []struct {
		in   Input
		want string
	}{
		{Input{Status: &channel.Status{State: channel.StateNeedsSignIn}}, "Sign in to report"},
		{Input{Status: &channel.Status{State: channel.StateNeedsSignIn}, Blocked: true}, "Sign-in is blocked on this laptop"},
		{Input{Status: &channel.Status{State: channel.StateReporting}, Blocked: true}, "Reporting"},
		{Input{Status: &channel.Status{State: channel.StatePaused}}, "Paused by your organization"},
		{Input{Status: &channel.Status{State: channel.StateOffline}}, "Cannot reach TrustOrbit"},
		{Input{Status: &channel.Status{State: channel.StateClock}}, "Set the clock of this laptop"},
		{Input{}, "The TrustOrbit service does not answer"},
	}
	for _, c := range cases {
		c.in.AppOrigin, c.in.Zone = app, time.UTC
		if got := shown(Items(c.in))[State].Title; got != c.want {
			t.Errorf("state line %q, want %q", got, c.want)
		}
	}
}

func TestLinks(t *testing.T) {
	items := shown(Items(Input{Status: &channel.Status{State: channel.StateNeedsSignIn}, AppOrigin: app, Zone: time.UTC}))
	if items[YourDevices].URL != app || items[PublishedList].URL != PublishedListURL {
		t.Errorf("links %+v", items)
	}
}
