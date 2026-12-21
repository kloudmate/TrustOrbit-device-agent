// Package menu holds the items of the menu icon of the user part, from the status of the service,
// the icon that shows whether something needs the person, and the notices of checks that start
// failing.
// The sign-out of the menu ends the token only through the region, which records it and shows it
// to the Owners and Admins. The quit closes the menu only: the service keeps reading and reporting,
// so no item of the menu stops the reports unseen.
package menu

import (
	"fmt"
	"net/url"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
)

// ItemID names one item of the menu.
type ItemID string

const (
	// Problem is the one line that names what needs the person, shown only then.
	Problem   ItemID = "problem"
	CheckNow  ItemID = "checkNow"
	MyDevices ItemID = "myDevices"
	Update    ItemID = "update"
	Separator ItemID = "separator"
	SignIn    ItemID = "signIn"
	SignOut   ItemID = "signOut"
	Quit      ItemID = "quit"
)

// Order is the order of the items in the menu. SignIn and SignOut are never shown together.
var Order = []ItemID{Problem, CheckNow, MyDevices, Update, Separator, SignIn, SignOut, Quit}

// MaxCheckName bounds the name of a check in a notification. The region names each check in at
// most 32 characters.
const MaxCheckName = 32

type Item struct {
	ID    ItemID
	Title string
	// Shown is false for an item that this status leaves out.
	Shown bool
	// URL is the address that a click opens, or empty.
	URL string
}

type Input struct {
	// Status is the last status of the service, or nil when the service did not answer.
	Status *channel.Status
	// Stopped says that the service did not answer: it is not running, or the channel failed. A
	// refusal of a user part outside the console is an answer, and leaves it false.
	Stopped bool
	// Blocked says that the local page got no request after it was opened.
	Blocked bool
	// AppOrigin is the web app of the region.
	AppOrigin string
}

// Items gives each item of the menu, in Order.
func Items(in Input) []Item {
	signIn, signedIn, update := false, false, false
	devices := in.AppOrigin
	if s := in.Status; s != nil {
		signIn = s.State == channel.StateNeedsSignIn
		signedIn = !signIn && s.State != channel.StateSigningOut
		update = s.UpdateAvailable
		if s.OrganizationID != "" {
			devices = in.AppOrigin + "/o/" + url.PathEscape(s.OrganizationID) + "/devices/own"
		}
	}
	problem := problemOf(in, signedIn)
	return []Item{
		{ID: Problem, Title: problem, Shown: problem != "", URL: devices},
		{ID: CheckNow, Title: "Check now", Shown: signedIn},
		{ID: MyDevices, Title: "My devices", Shown: true, URL: devices},
		{ID: Update, Title: "Update available", Shown: update, URL: devices},
		{ID: Separator, Shown: true},
		{ID: SignIn, Title: "Sign in", Shown: signIn},
		{ID: SignOut, Title: "Sign out", Shown: signedIn},
		{ID: Quit, Title: "Quit", Shown: true},
	}
}

// problemOf names the first of these that holds: the service does not answer, the sign-in is
// blocked, a sign-in is needed, the clock is off, the region cannot be reached, the organization
// paused the device, or checks fail. It gives "" when nothing needs the person, also when the
// service refused this user part, as in a session that is not at the console.
func problemOf(in Input, signedIn bool) string {
	s := in.Status
	switch {
	case s == nil && in.Stopped:
		return "Agent stopped"
	case s == nil:
		return ""
	case s.State == channel.StateNeedsSignIn && in.Blocked:
		return "Sign-in blocked"
	case s.State == channel.StateNeedsSignIn:
		return "Sign in needed"
	case s.State == channel.StateClock:
		return "Fix clock"
	case s.State == channel.StateOffline:
		return "Offline"
	case s.State == channel.StatePaused:
		return "Paused"
	case signedIn && len(s.FailingChecks) == 1:
		return "1 check failing"
	case signedIn && len(s.FailingChecks) > 1:
		return fmt.Sprintf("%d checks failing", len(s.FailingChecks))
	}
	return ""
}

// IconOf gives the icon of the menu for its items: the warning icon whenever the problem line shows.
func IconOf(items []Item) Icon {
	for _, item := range items {
		if item.ID == Problem && item.Shown {
			return IconWarning
		}
	}
	return IconPlain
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
