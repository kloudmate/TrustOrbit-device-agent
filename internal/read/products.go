package read

import (
	"strings"
	"unicode"
)

// Product is one listed product: its bundle IDs on macOS and its display names on Windows. A
// change of a list is a new agent version. Each product names the source that shows its IDs and
// names, so a later change can check them again.
type Product struct {
	Name         string
	BundleIDs    []string
	DisplayNames []string
	Source       string
}

// PasswordManagers are the listed password managers. The agent reads only whether one is
// installed as an app, never anything from it. The Passwords app comes with macOS 15 and later, in
// /System/Applications. Apple lists its ID for iPhone and iPad, and the Mac app has the same one.
// An app of the Mac App Store names Apple's lookup of the store as its source, which gives the
// bundle ID of the app. Only Mac apps are listed, not iPhone and iPad apps that run on a Mac. So
// Dashlane, whose app on the Mac is its iPhone and iPad app, is not listed.
var PasswordManagers = []Product{
	{Name: "Passwords", BundleIDs: []string{PasswordsAppID}, Source: "https://support.apple.com/guide/deployment/bundle-ids-for-native-iphone-and-ipad-apps-depece748c41/web"},
	{Name: "1Password", BundleIDs: []string{"com.1password.1password", "com.agilebits.onepassword7"}, DisplayNames: []string{"1Password"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/1password"},
	{Name: "1Password for Safari", BundleIDs: []string{"com.1password.safari"}, Source: "https://itunes.apple.com/lookup?id=1569813296"},
	{Name: "Bitwarden", BundleIDs: []string{"com.bitwarden.desktop"}, DisplayNames: []string{"Bitwarden"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/bitwarden"},
	{Name: "Enpass", BundleIDs: []string{"in.sinew.Enpass-Desktop.App"}, DisplayNames: []string{"Enpass"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/enpass"},
	{Name: "Enpass (Mac App Store)", BundleIDs: []string{"in.sinew.Enpass-Desktop"}, Source: "https://itunes.apple.com/lookup?id=732710998"},
	{Name: "KeePass", DisplayNames: []string{"KeePass Password Safe"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/keepass"},
	{Name: "KeePassXC", BundleIDs: []string{"org.keepassxc.keepassxc"}, DisplayNames: []string{"KeePassXC"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/keepassxc"},
	{Name: "Keeper", BundleIDs: []string{"com.keepersecurity.passwordmanager"}, DisplayNames: []string{"Keeper Password Manager"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/keeper-password-manager"},
	{Name: "Keeper (Mac App Store)", BundleIDs: []string{"com.callpod.keepermac.lite"}, Source: "https://itunes.apple.com/lookup?id=414781829"},
	{Name: "Keeper for Safari", BundleIDs: []string{"com.keepersecurity.safari.keeperfill"}, Source: "https://itunes.apple.com/lookup?id=6444685332"},
	{Name: "LastPass", BundleIDs: []string{"com.lastpass.lastpassmacdesktop", "com.lastpass.LastPass"}, DisplayNames: []string{"LastPass Universal Windows Installer", "LastPass"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/lastpass"},
	{Name: "LastPass for Safari", BundleIDs: []string{"com.lastpass.lastpassforsafari"}, Source: "https://itunes.apple.com/lookup?id=6504626762"},
	{Name: "MacPass", BundleIDs: []string{"com.hicknhacksoftware.MacPass"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/macpass"},
	{Name: "NordPass", BundleIDs: []string{"com.nordsec.nordpass"}, DisplayNames: []string{"NordPass"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/nordpass"},
	{Name: "NordPass (Mac App Store)", BundleIDs: []string{"com.nordpass.safari.app.password.manager"}, Source: "https://itunes.apple.com/lookup?id=6443917910"},
	{Name: "Proton Pass", BundleIDs: []string{"me.proton.pass.electron"}, DisplayNames: []string{"Proton Pass"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/proton-pass"},
	{Name: "Proton Pass for Safari", BundleIDs: []string{"me.proton.pass.catalyst"}, Source: "https://itunes.apple.com/lookup?id=6502835663"},
	{Name: "RoboForm", BundleIDs: []string{"com.sibersystems.RoboFormMac", "com.SiberSystems.RoboForm"}, DisplayNames: []string{"RoboForm"}, Source: "https://github.com/Homebrew/homebrew-cask/blob/main/Casks/r/roboform.rb"},
	{Name: "Sticky Password", DisplayNames: []string{"Sticky Password"}, Source: "https://advanceduninstaller.com/Sticky-Password-cfbf7b1c7f59ed85b84cd698c811f56d-application.htm"},
	{Name: "Strongbox", BundleIDs: []string{"com.markmcguill.strongbox.mac.pro"}, Source: "https://doesitarm.com/app/strongbox"},
	{Name: "Strongbox (Non-Universal)", BundleIDs: []string{"com.markmcguill.strongbox.mac"}, Source: "https://itunes.apple.com/lookup?id=1270075435"},
	{Name: "Zoho Vault for Safari", BundleIDs: []string{"com.zoho.vault.mac"}, Source: "https://itunes.apple.com/lookup?id=1512156331"},
}

// PasswordsAppID is the bundle ID of the Passwords app of macOS.
const PasswordsAppID = "com.apple.Passwords"

// Antivirus are the listed antivirus apps of macOS. Windows reads the Security Center instead.
// XProtect is not among them: it is no app, and it counts only from its own bundle.
var Antivirus = []Product{
	{Name: "Microsoft Defender", BundleIDs: []string{"com.microsoft.wdav"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/microsoft-defender"},
	{Name: "CrowdStrike Falcon", BundleIDs: []string{"com.crowdstrike.falcon.App"}, Source: "https://www.ninjaone.com/docs/apple-macos-custom-payloads/macos-mdm-crowdstrike-falcon-configuration/"},
	{Name: "Malwarebytes", BundleIDs: []string{"com.malwarebytes.mbam.frontend.application"}, Source: "https://github.com/fleetdm/fleet/tree/main/ee/maintained-apps/outputs/malwarebytes"},
	{Name: "SentinelOne", BundleIDs: []string{"com.sentinelone.extensions-wrapper"}, Source: "https://support.addigy.com/hc/en-us/articles/4403549704723"},
	{Name: "Cortex XDR", BundleIDs: []string{"com.paloaltonetworks.cortex.app"}, Source: "https://cortex-docs.paloaltonetworks.com/cortex-xdr-agent/9.0/cortex-xdr-agent-for-macos/install-the-cortex-xdr-agent-for-mac/install-the-cortex-xdr-agent-using-jamf"},
	{Name: "Jamf Protect", BundleIDs: []string{"com.jamf.protect.daemon"}, Source: "https://doesitarm.com/app/jamf-protect"},
	{Name: "Trend Micro", BundleIDs: []string{"com.trendmicro.tmsm.MainUI"}, Source: "https://success.trendmicro.com/en-us/solution/ka-0011072"},
}

// XProtect is the antivirus built into macOS. Apple describes it at
// https://support.apple.com/guide/platform-support/sup95904c270/web but publishes no ID of its
// bundle, so the source is a reading of the bundle on a Mac.
var XProtect = Product{Name: "XProtect", BundleIDs: []string{"com.apple.XProtect"}, Source: "https://github.com/CISOfy/lynis/issues/1816"}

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
