package read

// Product is one listed product of macOS, found by its bundle IDs. A change of a list is a new
// agent version. Each product names the source that shows its IDs, so a later change can check
// them again.
type Product struct {
	Name      string
	BundleIDs []string
	Source    string
}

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
