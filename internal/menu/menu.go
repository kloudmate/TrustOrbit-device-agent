// Package menu holds the items of the menu icon of the user part, from the status of the service.
// The menu has no sign-out and no quit: a token ends only by a move, a revoke or the end of the
// person, and the service reports whether the menu runs or not.
package menu

import (
	"net/url"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
)

// ItemID names one item of the menu.
type ItemID string

const (
	State         ItemID = "state"
	LastReport    ItemID = "lastReport"
	SignIn        ItemID = "signIn"
	Update        ItemID = "update"
	PublishedList ItemID = "publishedList"
	YourDevices   ItemID = "yourDevices"
)

// Order is the order of the items in the menu.
var Order = []ItemID{State, LastReport, SignIn, Update, PublishedList, YourDevices}

// PublishedListURL is the published list of the agent, in its public repository.
const PublishedListURL = "https://github.com/kloudmate/trustorbit-device-agent/blob/develop/docs/published-list.md"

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
}

// Items gives each item of the menu, in Order.
func Items(in Input) []Item {
	state := "The TrustOrbit service does not answer"
	signIn, update := false, false
	lastReport := "Last report: none"
	devices := in.AppOrigin
	if s := in.Status; s != nil {
		if title, ok := stateTitles[s.State]; ok {
			state = title
		}
		signIn = s.State == channel.StateNeedsSignIn
		update = s.UpdateAvailable
		if at, err := time.Parse(time.RFC3339, s.LastReportAt); err == nil {
			lastReport = "Last report: " + at.In(in.Zone).Format("Jan 2, 15:04")
		}
		if s.OrganizationID != "" {
			devices = in.AppOrigin + "/o/" + url.PathEscape(s.OrganizationID) + "/devices/own"
		}
	}
	if in.Blocked && signIn {
		state = "Sign-in is blocked on this device"
	}
	return []Item{
		{ID: State, Title: state, Shown: true},
		{ID: LastReport, Title: lastReport, Shown: true},
		{ID: SignIn, Title: "Sign in", Shown: signIn, Clickable: true},
		{ID: Update, Title: "Update available", Shown: update, Clickable: true, URL: devices},
		{ID: PublishedList, Title: "What the agent reads", Shown: true, Clickable: true, URL: PublishedListURL},
		{ID: YourDevices, Title: "Open Your devices", Shown: true, Clickable: true, URL: devices},
	}
}
