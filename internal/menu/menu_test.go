package menu

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"reflect"
	"strings"
	"testing"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
)

const (
	app     = "https://app.example.test"
	orgID   = "org_2a3b4c5d6e7f8g"
	devices = app + "/o/" + orgID + "/devices/own"
)

func shown(items []Item) map[ItemID]Item {
	m := map[ItemID]Item{}
	for _, item := range items {
		if item.Shown {
			m[item.ID] = item
		}
	}
	return m
}

var (
	disk = region.FailingCheck{CheckID: "chk_2a3b4c5d6e7f8g", Name: "Disk encryption"}
	lock = region.FailingCheck{CheckID: "chk_2a3b4c5d6e7f8h", Name: "Screen lock"}
)

// statuses holds a status of each state, with failing checks and a newer version where they can
// show.
func statuses() []*channel.Status {
	failing := []region.FailingCheck{disk, lock}
	return []*channel.Status{
		nil,
		{State: channel.StateNeedsSignIn},
		{State: channel.StateReporting, UpdateAvailable: true, OrganizationID: orgID, FailingChecks: []region.FailingCheck{}},
		{State: channel.StateReporting, OrganizationID: orgID, FailingChecks: failing},
		{State: channel.StatePaused, FailingChecks: failing},
		{State: channel.StateOffline, FailingChecks: failing},
		{State: channel.StateClock, FailingChecks: failing},
		{State: channel.StateSigningOut, FailingChecks: failing},
	}
}

// The sign-out of the menu goes through the service, which tells the region, and the quit closes
// the menu only. No other item stops, removes or disconnects anything, in any state.
func TestOnlyTheRuledSignOutAndQuit(t *testing.T) {
	for _, status := range statuses() {
		for _, blocked := range []bool{false, true} {
			items := Items(Input{Status: status, Blocked: blocked, AppOrigin: app})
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
			if quit := got[Quit]; quit.Title != "Quit" || quit.URL != "" {
				t.Errorf("quit item %+v", quit)
			}
			if signOut, ok := got[SignOut]; ok && (signOut.Title != "Sign out" || signOut.URL != "") {
				t.Errorf("sign-out item %+v", signOut)
			}
		}
	}
}

type line struct {
	id    ItemID
	title string
}

// The menu of each state, top to bottom, and its icon: the warning icon exactly when the problem
// line shows.
func TestMenuOfEachState(t *testing.T) {
	failing := []region.FailingCheck{disk, lock}
	signedIn := []line{{CheckNow, "Check now"}, {MyDevices, "My devices"}, {Separator, ""}, {SignOut, "Sign out"}, {Quit, "Quit"}}
	problem := func(title string, rest []line) []line { return append([]line{{Problem, title}}, rest...) }
	cases := []struct {
		name string
		in   Input
		want []line
	}{
		{"service does not answer", Input{Stopped: true}, []line{{Problem, "Agent stopped"}, {MyDevices, "My devices"}, {Separator, ""}, {Quit, "Quit"}}},
		{"service refused this user part", Input{}, []line{{MyDevices, "My devices"}, {Separator, ""}, {Quit, "Quit"}}},
		{"needs sign-in", Input{Status: &channel.Status{State: channel.StateNeedsSignIn, FailingChecks: failing}},
			problem("Sign in needed", []line{{MyDevices, "My devices"}, {Separator, ""}, {SignIn, "Sign in"}, {Quit, "Quit"}})},
		{"sign-in blocked", Input{Status: &channel.Status{State: channel.StateNeedsSignIn}, Blocked: true},
			problem("Sign-in blocked", []line{{MyDevices, "My devices"}, {Separator, ""}, {SignIn, "Sign in"}, {Quit, "Quit"}})},
		{"reporting, no answer yet", Input{Status: &channel.Status{State: channel.StateReporting}}, signedIn},
		{"reporting, all pass", Input{Status: &channel.Status{State: channel.StateReporting, FailingChecks: []region.FailingCheck{}}}, signedIn},
		{"reporting, a blocked page no longer counts", Input{Status: &channel.Status{State: channel.StateReporting}, Blocked: true}, signedIn},
		{"one check failing", Input{Status: &channel.Status{State: channel.StateReporting, FailingChecks: []region.FailingCheck{lock}}},
			problem("1 check failing", signedIn)},
		{"two checks failing and an update", Input{Status: &channel.Status{State: channel.StateReporting, UpdateAvailable: true, FailingChecks: failing}},
			[]line{{Problem, "2 checks failing"}, {CheckNow, "Check now"}, {MyDevices, "My devices"}, {Update, "Update available"}, {Separator, ""}, {SignOut, "Sign out"}, {Quit, "Quit"}}},
		{"clock before offline and checks", Input{Status: &channel.Status{State: channel.StateClock, FailingChecks: failing}}, problem("Fix clock", signedIn)},
		{"offline before checks", Input{Status: &channel.Status{State: channel.StateOffline, FailingChecks: failing}}, problem("Offline", signedIn)},
		{"paused before checks", Input{Status: &channel.Status{State: channel.StatePaused, FailingChecks: failing}}, problem("Paused", signedIn)},
		{"signing out", Input{Status: &channel.Status{State: channel.StateSigningOut, FailingChecks: failing}},
			[]line{{MyDevices, "My devices"}, {Separator, ""}, {Quit, "Quit"}}},
	}
	for _, c := range cases {
		c.in.AppOrigin = app
		items := Items(c.in)
		var got []line
		for _, item := range items {
			if item.Shown {
				got = append(got, line{item.ID, item.Title})
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: menu %v, want %v", c.name, got, c.want)
		}
		want := IconPlain
		if c.want[0].id == Problem {
			want = IconWarning
		}
		if icon := IconOf(items); icon != want {
			t.Errorf("%s: icon %v, want %v", c.name, icon, want)
		}
	}
}

// Each title is one to three words, with no sentence.
func TestShortTitles(t *testing.T) {
	for _, status := range statuses() {
		for _, item := range Items(Input{Status: status, AppOrigin: app}) {
			if item.ID == Separator {
				continue
			}
			words := len(strings.Fields(item.Title))
			if item.Shown && (words < 1 || words > 3 || strings.ContainsAny(item.Title, ".:")) {
				t.Errorf("title %q", item.Title)
			}
		}
	}
}

// The problem line, My devices and Update available open My devices of the organization, or the web
// app before the first sign-in.
func TestLinks(t *testing.T) {
	status := &channel.Status{State: channel.StateOffline, UpdateAvailable: true, OrganizationID: orgID}
	items := shown(Items(Input{Status: status, AppOrigin: app}))
	for _, id := range []ItemID{Problem, MyDevices, Update} {
		if items[id].URL != devices {
			t.Errorf("%s opens %q", id, items[id].URL)
		}
	}
	for _, id := range []ItemID{CheckNow, SignOut, Quit} {
		if items[id].URL != "" {
			t.Errorf("%s opens %q", id, items[id].URL)
		}
	}
	items = shown(Items(Input{Status: &channel.Status{State: channel.StateNeedsSignIn}, AppOrigin: app}))
	if items[Problem].URL != app || items[MyDevices].URL != app {
		t.Errorf("links before the sign-in %+v", items)
	}
	items = shown(Items(Input{Stopped: true, AppOrigin: app}))
	if items[Problem].URL != app || items[MyDevices].URL != app {
		t.Errorf("links of a stopped service %+v", items)
	}
}

// Both icons are template icons, black on clear, of one size. They share the ring and differ only
// inside it: a dot, or a "!".
func TestIcons(t *testing.T) {
	plain, err := png.Decode(bytes.NewReader(IconPlain.PNG()))
	if err != nil {
		t.Fatal(err)
	}
	warning, err := png.Decode(bytes.NewReader(IconWarning.PNG()))
	if err != nil {
		t.Fatal(err)
	}
	for name, img := range map[string]image.Image{"plain": plain, "warning": warning} {
		if img.Bounds().Dx() != IconSize || img.Bounds().Dy() != IconSize {
			t.Errorf("%s icon of %v", name, img.Bounds())
		}
		for y := range IconSize {
			for x := range IconSize {
				r, g, b, a := img.At(x, y).RGBA()
				if (a != 0 && a != 0xffff) || r != 0 || g != 0 || b != 0 {
					t.Fatalf("%s icon has a pixel of color %d %d %d %d", name, r, g, b, a)
				}
			}
		}
	}
	opaque := func(c color.Color) bool {
		_, _, _, a := c.RGBA()
		return a != 0
	}
	inside := 0
	for y := range IconSize {
		for x := range IconSize {
			dx, dy := float64(x)-21.5, float64(y)-21.5
			p, w := opaque(plain.At(x, y)), opaque(warning.At(x, y))
			if dx*dx+dy*dy >= 13.5*13.5 && p != w {
				t.Fatalf("the ring differs at %d,%d", x, y)
			}
			if p != w {
				inside++
			}
		}
	}
	if inside == 0 {
		t.Error("the two icons are the same")
	}
	// The dot reaches right of the "!", and the bar of the "!" reaches above the dot.
	if !opaque(plain.At(25, 21)) || opaque(warning.At(25, 21)) || opaque(plain.At(21, 13)) || !opaque(warning.At(21, 13)) {
		t.Error("the inside of the icons is not a dot and a \"!\"")
	}
	// The point of the "!" sits below its bar, apart from it, in each column of the mark.
	for x := 20; x <= 23; x++ {
		if !opaque(warning.At(x, 24)) || opaque(warning.At(x, 25)) || opaque(warning.At(x, 27)) || !opaque(warning.At(x, 30)) {
			t.Errorf("column %d of the \"!\" has no bar, gap and point", x)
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
