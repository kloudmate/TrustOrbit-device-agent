// Package menu holds the items of the menu icon of the user part, from the status of the service,
// and the notices of checks that start failing.
// The sign-out of the menu ends the token only through the region, which records it and shows it
// to the Owners and Admins. The quit closes the menu only: the service keeps reading and reporting,
// so no item of the menu stops the reports unseen.
package menu

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
)

// ItemID names one item of the menu.
type ItemID string

const (
	State         ItemID = "state"
	Checks        ItemID = "checks"
	LastReport    ItemID = "lastReport"
	SignIn        ItemID = "signIn"
	SignOut       ItemID = "signOut"
	Update        ItemID = "update"
	PublishedList ItemID = "publishedList"
	YourDevices   ItemID = "yourDevices"
	Quit          ItemID = "quit"
)

// Order is the order of the items in the menu. SignIn and SignOut are never shown together.
var Order = []ItemID{State, Checks, LastReport, SignIn, SignOut, Update, PublishedList, YourDevices, Quit}

// PublishedListURL is the published list of the agent, in its public repository.
const PublishedListURL = "https://github.com/kloudmate/trustorbit-device-agent/blob/develop/docs/published-list.md"

// MaxCheckName bounds the name of a check in the menu and in a notification. The region names each
// check in at most 32 characters.
const MaxCheckName = 32

type Item struct {
	ID    ItemID
	Title string
	// Shown is false for an item that this status leaves out.
	Shown bool
	// Clickable is false for a line that only shows a state.
	Clickable bool
	// URL is the address that a click opens, or empty.
	URL string
}

type Input struct {
	// Status is the last status of the service, or nil when the service did not answer.
	Status *channel.Status
	// Blocked says that the local page got no request after it was opened.
	Blocked bool
	// AppOrigin is the web app of the region.
	AppOrigin string
	// Zone gives the local time of the last report.
	Zone *time.Location
}

var stateTitles = map[string]string{
	channel.StateNeedsSignIn: "Sign in to report",
	channel.StateReporting:   "Reporting",
	channel.StatePaused:      "Paused by your organization",
	channel.StateOffline:     "Cannot reach TrustOrbit",
	channel.StateClock:       "Set the clock of this device",
	channel.StateSigningOut:  "Signing out…",
}

// Items gives each item of the menu, in Order.
func Items(in Input) []Item {
	state := "Not reporting"
	signIn, signOut, update := false, false, false
	lastReport := "Last report: none"
	checks := ""
	devices := in.AppOrigin
	if s := in.Status; s != nil {
		if title, ok := stateTitles[s.State]; ok {
			state = title
		}
		signIn = s.State == channel.StateNeedsSignIn
		signOut = !signIn && s.State != channel.StateSigningOut
		update = s.UpdateAvailable
		if at, err := time.Parse(time.RFC3339, s.LastReportAt); err == nil {
			lastReport = "Last report: " + at.In(in.Zone).Format("Jan 2, 15:04")
		}
		if s.OrganizationID != "" {
			devices = in.AppOrigin + "/o/" + url.PathEscape(s.OrganizationID) + "/devices/own"
		}
		if signOut && s.FailingChecks != nil {
			checks = checksLine(s)
		}
	}
	if in.Blocked && signIn {
		state = "Sign-in is blocked on this device"
	}
	return []Item{
		{ID: State, Title: state, Shown: true},
		{ID: Checks, Title: checks, Shown: checks != ""},
		{ID: LastReport, Title: lastReport, Shown: true},
		{ID: SignIn, Title: "Sign in", Shown: signIn, Clickable: true},
		{ID: SignOut, Title: "Sign out", Shown: signOut, Clickable: true},
		{ID: Update, Title: "Update available", Shown: update, Clickable: true, URL: devices},
		{ID: PublishedList, Title: "What the agent reads", Shown: true, Clickable: true, URL: PublishedListURL},
		{ID: YourDevices, Title: "Open Your devices", Shown: true, Clickable: true, URL: devices},
		{ID: Quit, Title: "Quit", Shown: true, Clickable: true},
	}
}

func checksLine(s *channel.Status) string {
	n := len(s.FailingChecks)
	if n == 0 {
		return "All checks pass"
	}
	names := make([]string, n)
	for i, c := range s.FailingChecks {
		names[i] = CheckName(c.Name)
	}
	noun := "checks"
	if n == 1 {
		noun = "check"
	}
	return fmt.Sprintf("%d %s failing: %s", n, noun, strings.Join(names, ", "))
}

// CheckName cuts the name of a check to MaxCheckName characters.
func CheckName(name string) string {
	runes := []rune(name)
	if len(runes) <= MaxCheckName {
		return name
	}
	return string(runes[:MaxCheckName-1]) + "…"
}

// Watch remembers the failing checks of the last report answer it saw, so a notification names a
// check only when it starts failing.
type Watch struct {
	// failing holds the check IDs of the last answer seen, nil before the first answer after a
	// start of the user part or a sign-in.
	failing map[string]bool
}

// Notices gives the names of the checks that fail in this status and did not in the last answer
// seen: none while a check stays failing, none on pass, and none at the first answer after a start
// or a sign-in, which only sets what was seen.
func (w *Watch) Notices(s *channel.Status) []string {
	if s == nil {
		return nil
	}
	if s.State == channel.StateNeedsSignIn || s.State == channel.StateSigningOut {
		w.failing = nil
		return nil
	}
	if s.FailingChecks == nil {
		return nil
	}
	seen := w.failing
	w.failing = map[string]bool{}
	var names []string
	for _, c := range s.FailingChecks {
		w.failing[c.CheckID] = true
		if seen != nil && !seen[c.CheckID] {
			names = append(names, CheckName(c.Name))
		}
	}
	return names
}
