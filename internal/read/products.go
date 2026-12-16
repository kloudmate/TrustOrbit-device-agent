package read

import (
	"strings"
	"unicode"
)

// Product is one listed product: its bundle IDs on macOS and its display names on Windows. A
// change of a list is a new agent version.
type Product struct {
	Name         string
	BundleIDs    []string
	DisplayNames []string
}

// PasswordManagers are the listed password managers. The agent reads only whether one is
// installed, never anything from it. The Passwords app of macOS is on each Mac, so it is not
// listed: it would prove nothing.
var PasswordManagers = []Product{
	{Name: "1Password", BundleIDs: []string{"com.1password.1password", "com.agilebits.onepassword7"}, DisplayNames: []string{"1Password"}},
	{Name: "Bitwarden", BundleIDs: []string{"com.bitwarden.desktop"}, DisplayNames: []string{"Bitwarden"}},
	{Name: "Dashlane", DisplayNames: []string{"Dashlane"}},
	{Name: "KeePass", DisplayNames: []string{"KeePass Password Safe"}},
	{Name: "KeePassXC", BundleIDs: []string{"org.keepassxc.keepassxc"}, DisplayNames: []string{"KeePassXC"}},
	{Name: "Keeper", DisplayNames: []string{"Keeper Password Manager"}},
	{Name: "LastPass", BundleIDs: []string{"com.lastpass.LastPass"}, DisplayNames: []string{"LastPass"}},
	{Name: "NordPass", BundleIDs: []string{"com.nordsec.nordpass"}, DisplayNames: []string{"NordPass"}},
	{Name: "Proton Pass", BundleIDs: []string{"me.proton.pass.electron"}, DisplayNames: []string{"Proton Pass"}},
	{Name: "RoboForm", DisplayNames: []string{"RoboForm"}},
}

// Antivirus are the listed antivirus products of macOS. Windows reads the Security Center
// instead. XProtect is on each Mac, so it is not listed.
var Antivirus = []Product{
	{Name: "Microsoft Defender", BundleIDs: []string{"com.microsoft.wdav"}},
	{Name: "CrowdStrike Falcon", BundleIDs: []string{"com.crowdstrike.falcon.App"}},
	{Name: "Malwarebytes", BundleIDs: []string{"com.malwarebytes.mbam.frontend.application"}},
}

// MatchesDisplayName tells whether a Windows display name is one of the product, in any case:
// equal to a listed name, or the name, a space and a digit, as a version follows it. So
// "KeePass Password Safe 2.57" matches and "1Password CLI" does not.
func (p Product) MatchesDisplayName(displayName string) bool {
	for _, name := range p.DisplayNames {
		if len(displayName) < len(name) || !strings.EqualFold(displayName[:len(name)], name) {
			continue
		}
		rest := displayName[len(name):]
		if rest == "" || (len(rest) >= 2 && rest[0] == ' ' && unicode.IsDigit(rune(rest[1]))) {
			return true
		}
	}
	return false
}
