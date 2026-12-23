// Package menu holds the items of the menu icon of the user part, from the status of the service,
// the icon that shows whether something needs the person, and the notices of checks that start
// failing.
// The sign-out of the menu ends the token only through the region, which records it and shows it
// to the Owners and Admins. The quit closes the menu only: the service keeps reading and reporting,
// so no item of the menu stops the reports unseen.
package menu

import (
	"fmt"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
)

// ItemID names one item of the menu.
type ItemID string

const (
	// Problem is the one line that names what needs the person, shown only then. It is a status, not
	// clickable: the items below it fix it.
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
	// Clickable is false for a status line. Check now stays clickable while signed in, except while
	// it shows Checking…: the service keeps its own bounds, and a click it does not take still
	// refreshes the menu.
	Clickable bool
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
	// Checking says that the person clicked Check now within the last few seconds.
	Checking bool
	// AppOrigin is the web app of the region.
	AppOrigin string
}

// Items gives each item of the menu, in Order.
func Items(in Input) []Item {
	signIn, signedIn, update := false, false, false
	// The web app opens the devices in the organization of the person signed in to the browser. An
	// organization from the enrollment can be one that the region no longer knows.
	devices := in.AppOrigin + "/devices/own"
	if s := in.Status; s != nil {
		signIn = offersSignIn(s)
		signedIn = isSignedIn(s)
		update = s.UpdateAvailable
	}
	problem := problemOf(in, signedIn)
	checkNow := "Check now"
	if in.Checking {
		checkNow = "Checking…"
	}
	return []Item{
		{ID: Problem, Title: problem, Shown: problem != ""},
		{ID: CheckNow, Title: checkNow, Shown: signedIn, Clickable: !in.Checking},
		{ID: MyDevices, Title: "My devices", Shown: true, Clickable: true, URL: devices},
		{ID: Update, Title: "Update available", Shown: update, Clickable: true, URL: devices},
		{ID: Separator, Shown: true},
		{ID: SignIn, Title: "Sign in", Shown: signIn, Clickable: true},
		{ID: SignOut, Title: "Sign out", Shown: signedIn, Clickable: true},
		{ID: Quit, Title: "Quit", Shown: true, Clickable: true},
	}
}

// problemOf names the first of these that holds: the service does not answer, the sign-in is
// blocked, the clock is off, the region cannot be reached, the organization paused the device, or
// checks fail. It gives "" when nothing needs the person, also when the service refused this user
// part, as in a session that is not at the console, and during a wait that the region asked for,
// which the person cannot change. A needed sign-in has no line, as the Sign in item says it. An
// account that did not sign the device in sees only what blocks its own sign-in.
func problemOf(in Input, signedIn bool) string {
	s := in.Status
	switch {
	case s == nil && in.Stopped:
		return "Agent stopped"
	case s == nil:
		return ""
	case offersSignIn(s) && in.Blocked:
		return "Sign-in blocked"
	case offersSignIn(s):
		return ""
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

// IconOf gives the icon of the menu: the warning icon whenever the problem line shows, and while
// the device needs a sign-in, as it does not report then.
func IconOf(in Input) Icon {
	if problemOf(in, in.Status != nil && isSignedIn(in.Status)) != "" || (in.Status != nil && in.Status.State == channel.StateNeedsSignIn) {
		return IconWarning
	}
	return IconPlain
}

// isSignedIn tells whether this account signed the device in and has not asked to sign it out.
func isSignedIn(s *channel.Status) bool {
	return !offersSignIn(s) && s.State != channel.StateSigningOut
}

// offersSignIn tells whether this account can sign the device in: nobody did, or another account
// did, and then the sign-in page asks to confirm the move.
func offersSignIn(s *channel.Status) bool {
	return s.State == channel.StateNeedsSignIn || s.State == channel.StateOtherAccount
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
	if !isSignedIn(s) {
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
