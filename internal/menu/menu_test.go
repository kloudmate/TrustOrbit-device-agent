package menu

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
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

// The sign-out of the menu goes through the service, which tells the region, and the quit closes
// the menu only. No other item stops, removes or disconnects anything, in any state.
func TestOnlyTheRuledSignOutAndQuit(t *testing.T) {
	for _, status := range []*channel.Status{
		nil,
		{State: channel.StateNeedsSignIn},
		{State: channel.StateReporting, UpdateAvailable: true, OrganizationID: "org_2a3b4c5d6e7f8g", FailingChecks: []region.FailingCheck{}},
		{State: channel.StatePaused},
		{State: channel.StateOffline},
		{State: channel.StateClock},
		{State: channel.StateSigningOut},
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
			for _, word := range []string{"sign out", "sign-out", "log out", "quit", "exit", "disconnect", "remove", "stop", "uninstall"} {
				if strings.Contains(title, word) && item.ID != SignOut && item.ID != Quit {
					t.Errorf("item %q offers %s", item.Title, word)
				}
			}
		}
		got := shown(items)
		if quit := got[Quit]; quit.Title != "Quit" || !quit.Clickable || quit.URL != "" {
			t.Errorf("quit item %+v", quit)
		}
		if signOut, ok := got[SignOut]; ok && (signOut.Title != "Sign out" || signOut.URL != "") {
			t.Errorf("sign-out item %+v", signOut)
		}
	}
}

// One item toggles: Sign in before the sign-in, Sign out after it, neither while the sign-out waits
// for the region or while the service does not answer.
func TestSignInOrSignOut(t *testing.T) {
	cases := []struct {
		status          *channel.Status
		signIn, signOut bool
	}{
		{nil, false, false},
		{&channel.Status{State: channel.StateNeedsSignIn}, true, false},
		{&channel.Status{State: channel.StateReporting}, false, true},
		{&channel.Status{State: channel.StatePaused}, false, true},
		{&channel.Status{State: channel.StateOffline}, false, true},
		{&channel.Status{State: channel.StateClock}, false, true},
		{&channel.Status{State: channel.StateSigningOut}, false, false},
	}
	for _, c := range cases {
		items := shown(Items(Input{Status: c.status, AppOrigin: app, Zone: time.UTC}))
		_, signIn := items[SignIn]
		_, signOut := items[SignOut]
		if signIn != c.signIn || signOut != c.signOut {
			t.Errorf("%+v: sign in %v, sign out %v", c.status, signIn, signOut)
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

func TestStateLines(t *testing.T) {
	cases := []struct {
		in   Input
		want string
	}{
		{Input{Status: &channel.Status{State: channel.StateNeedsSignIn}}, "Sign in to report"},
		{Input{Status: &channel.Status{State: channel.StateNeedsSignIn}, Blocked: true}, "Sign-in is blocked on this device"},
		{Input{Status: &channel.Status{State: channel.StateReporting}, Blocked: true}, "Reporting"},
		{Input{Status: &channel.Status{State: channel.StatePaused}}, "Paused by your organization"},
		{Input{Status: &channel.Status{State: channel.StateOffline}}, "Cannot reach TrustOrbit"},
		{Input{Status: &channel.Status{State: channel.StateClock}}, "Set the clock of this device"},
		{Input{Status: &channel.Status{State: channel.StateSigningOut}}, "Signing out…"},
		{Input{}, "Not reporting"},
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

var (
	disk = region.FailingCheck{CheckID: "chk_2a3b4c5d6e7f8g", Name: "Disk encryption"}
	lock = region.FailingCheck{CheckID: "chk_2a3b4c5d6e7f8h", Name: "Screen lock"}
)

func TestChecksLine(t *testing.T) {
	long := region.FailingCheck{CheckID: "chk_2a3b4c5d6e7f8j", Name: strings.Repeat("é", 40)}
	cases := []struct {
		status *channel.Status
		want   string
	}{
		{&channel.Status{State: channel.StateReporting, FailingChecks: []region.FailingCheck{}}, "All checks pass"},
		{&channel.Status{State: channel.StateReporting, FailingChecks: []region.FailingCheck{lock}}, "1 check failing: Screen lock"},
		{&channel.Status{State: channel.StateReporting, FailingChecks: []region.FailingCheck{disk, lock}}, "2 checks failing: Disk encryption, Screen lock"},
		{&channel.Status{State: channel.StateOffline, FailingChecks: []region.FailingCheck{long}}, "1 check failing: " + strings.Repeat("é", 31) + "…"},
		{&channel.Status{State: channel.StateReporting}, ""},
		{&channel.Status{State: channel.StateNeedsSignIn, FailingChecks: []region.FailingCheck{lock}}, ""},
		{&channel.Status{State: channel.StateSigningOut, FailingChecks: []region.FailingCheck{lock}}, ""},
		{nil, ""},
	}
	for _, c := range cases {
		item, ok := shown(Items(Input{Status: c.status, AppOrigin: app, Zone: time.UTC}))[Checks]
		if item.Title != c.want || ok != (c.want != "") || item.Clickable || item.URL != "" {
			t.Errorf("%+v: checks line %+v, want %q", c.status, item, c.want)
		}
	}
}

func TestNotices(t *testing.T) {
	reporting := func(checks ...region.FailingCheck) *channel.Status {
		return &channel.Status{State: channel.StateReporting, FailingChecks: append([]region.FailingCheck{}, checks...)}
	}
	steps := []struct {
		name   string
		status *channel.Status
		want   []string
	}{
		{"first answer after a start: old failures", reporting(disk), nil},
		{"stays failing", reporting(disk), nil},
		{"service does not answer", nil, nil},
		{"answer not known", &channel.Status{State: channel.StateOffline}, nil},
		{"starts failing", reporting(disk, lock), []string{"Screen lock"}},
		{"stays failing in another order", reporting(lock, disk), nil},
		{"passes", reporting(lock), nil},
		{"fails again", reporting(lock, disk), []string{"Disk encryption"}},
		{"passes again", reporting(lock), nil},
		{"signed out", &channel.Status{State: channel.StateNeedsSignIn}, nil},
		{"signed in, no answer yet", &channel.Status{State: channel.StateReporting}, nil},
		{"first answer after the sign-in: old failures", reporting(disk, lock), nil},
		{"all pass", reporting(), nil},
		{"starts failing after a pass", reporting(lock), []string{"Screen lock"}},
		{"signing out", &channel.Status{State: channel.StateSigningOut, FailingChecks: []region.FailingCheck{lock}}, nil},
		{"first answer after the next sign-in: old failures", reporting(lock, disk), nil},
	}
	var w Watch
	for _, step := range steps {
		if got := w.Notices(step.status); !reflect.DeepEqual(got, step.want) {
			t.Errorf("%s: notices %q, want %q", step.name, got, step.want)
		}
	}
	long := region.FailingCheck{CheckID: "chk_2a3b4c5d6e7f8j", Name: strings.Repeat("x", 40)}
	if got := w.Notices(reporting(lock, disk, long)); len(got) != 1 || got[0] != strings.Repeat("x", 31)+"…" {
		t.Errorf("notice %q of a long name", got)
	}
}
