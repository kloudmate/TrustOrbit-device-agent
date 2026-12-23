// Package packaging tests the rules that the Windows installer source holds.
package packaging

import (
	"encoding/xml"
	"os"
	"strings"
	"testing"
)

type node struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Nodes   []node     `xml:",any"`
}

func (n node) attr(name string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// all gives each node of the tree with the element name and the attributes given.
func (n node) all(name string, attrs ...string) []node {
	var found []node
	match := n.XMLName.Local == name
	for i := 0; match && i+1 < len(attrs); i += 2 {
		match = n.attr(attrs[i]) == attrs[i+1]
	}
	if match {
		found = append(found, n)
	}
	for _, child := range n.Nodes {
		found = append(found, child.all(name, attrs...)...)
	}
	return found
}

func (n node) one(t *testing.T, name string, attrs ...string) node {
	t.Helper()
	found := n.all(name, attrs...)
	if len(found) != 1 {
		t.Fatalf("%d elements %s %q, want 1", len(found), name, attrs)
	}
	return found[0]
}

func source(t *testing.T) node {
	t.Helper()
	data, err := os.ReadFile("agent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	var root node
	if err := xml.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	return root
}

// The service of LLD 2.11: LocalSystem, start automatic and the event source of internal/logs. The
// restart actions are set by prepare, see cmd/agentd.
func TestTheServiceRunsAsLocalSystem(t *testing.T) {
	root := source(t)
	service := root.one(t, "ServiceInstall")
	for attr, want := range map[string]string{"Name": "TrustOrbitAgent", "Account": "LocalSystem", "Start": "auto", "Type": "ownProcess"} {
		if got := service.attr(attr); got != want {
			t.Errorf("ServiceInstall %s = %q, want %q", attr, got, want)
		}
	}
	if n := len(root.all("ServiceConfigFailureActions")); n != 0 {
		t.Errorf("%d ServiceConfigFailureActions, want 0: Windows Installer refuses a restart action, so prepare sets the recovery", n)
	}
	control := root.one(t, "ServiceControl")
	if control.attr("Name") != "TrustOrbitAgent" || control.attr("Start") != "install" || control.attr("Remove") != "uninstall" {
		t.Errorf("service control %v", control.Attrs)
	}
	source := root.one(t, "RegistryKey", "Key", `SYSTEM\CurrentControlSet\Services\EventLog\Application\TrustOrbitAgent`)
	if source.attr("Root") != "HKLM" || source.one(t, "RegistryValue", "Name", "EventMessageFile").attr("Value") == "" {
		t.Errorf("event source %v", source)
	}
}

// The user part sits at %ProgramFiles%\TrustOrbit\agent.exe, the path that the service admits, and
// the Run key of HKLM starts it in each logon session.
func TestTheUserPartStartsFromTheRunKey(t *testing.T) {
	root := source(t)
	programFiles := root.one(t, "StandardDirectory", "Id", "ProgramFiles64Folder")
	folder := programFiles.one(t, "Directory", "Id", "INSTALLFOLDER")
	if folder.attr("Name") != "TrustOrbit" {
		t.Errorf("install folder %q, want TrustOrbit", folder.attr("Name"))
	}
	if root.one(t, "File", "Id", "AgentExe").attr("Name") != "agent.exe" || root.one(t, "File", "Id", "AgentdExe").attr("Name") != "agentd.exe" {
		t.Error("the binaries are not agent.exe and agentd.exe")
	}
	run := root.one(t, "RegistryValue", "Key", `Software\Microsoft\Windows\CurrentVersion\Run`)
	if run.attr("Root") != "HKLM" || run.attr("Value") != `"[#AgentExe]"` {
		t.Errorf("Run key %v", run.Attrs)
	}
	for _, component := range root.all("Component") {
		if component.attr("Bitness") != "always64" {
			t.Errorf("component %s is not 64-bit", component.attr("Id"))
		}
	}
}

// The installer refuses Windows before 10 22H2, and the x64 package refuses Windows on ARM.
func TestTheInstallerRefusesOldWindowsAndTheWrongArchitecture(t *testing.T) {
	root := source(t)
	build := root.one(t, "Property", "Id", "WINDOWS_CURRENT_BUILD").one(t, "RegistrySearch")
	if build.attr("Key") != `SOFTWARE\Microsoft\Windows NT\CurrentVersion` || build.attr("Name") != "CurrentBuildNumber" {
		t.Errorf("build search %v", build.Attrs)
	}
	conditions := map[string]bool{}
	for _, l := range root.all("Launch") {
		conditions[l.attr("Condition")] = true
	}
	for _, want := range []string{
		"Installed OR (WINDOWS_CURRENT_BUILD AND WINDOWS_CURRENT_BUILD >= 19045)",
		`Installed OR NATIVE_ARCHITECTURE = "AMD64"`,
	} {
		if !conditions[want] {
			t.Errorf("no launch condition %q in %v", want, conditions)
		}
	}
	data, err := os.ReadFile("agent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	x64 := strings.Index(text, "<?if $(sys.BUILDARCH) = x64 ?>")
	arch := strings.Index(text, `Id="NATIVE_ARCHITECTURE"`)
	end := strings.Index(text, "<?endif?>")
	if x64 < 0 || !(x64 < arch && arch < end) {
		t.Error("the architecture condition is not only in the x64 package")
	}
}

// A failed upgrade leaves the old version in place only when its removal is inside the transaction.
func TestAFailedUpgradeRollsBackToTheOldVersion(t *testing.T) {
	upgrade := source(t).one(t, "MajorUpgrade")
	if got := upgrade.attr("Schedule"); got != "afterInstallInitialize" {
		t.Errorf("the old version is removed at %q, want afterInstallInitialize", got)
	}
}

// The store folder rule runs as LocalSystem before the service starts, and its failure fails the
// install. The uninstall removes the token store, and the uninstall inside an upgrade keeps it.
func TestTheInstallerPreparesAndRemovesTheStore(t *testing.T) {
	root := source(t)
	prepare := root.one(t, "CustomAction", "Id", "PrepareStore")
	for attr, want := range map[string]string{"FileRef": "AgentdExe", "ExeCommand": "prepare", "Execute": "deferred", "Impersonate": "no", "Return": "check"} {
		if got := prepare.attr(attr); got != want {
			t.Errorf("PrepareStore %s = %q, want %q", attr, got, want)
		}
	}
	step := root.one(t, "Custom", "Action", "PrepareStore")
	if step.attr("After") != "InstallServices" || step.attr("Before") != "" || step.attr("Condition") != `NOT REMOVE~="ALL"` {
		t.Errorf("PrepareStore runs %v", step.Attrs)
	}
	store := root.one(t, "Directory", "Id", "StoreFolder")
	if store.attr("Name") != "agent" {
		t.Errorf("store folder %q, want agent", store.attr("Name"))
	}
	files := root.one(t, "RemoveFile", "Id", "StoreFiles")
	if files.attr("Property") != "STORE_FOLDER_TO_EMPTY" || files.attr("Name") != "*" || files.attr("On") != "uninstall" {
		t.Errorf("store files removed %v", files.Attrs)
	}
	empty := root.one(t, "SetProperty", "Id", "STORE_FOLDER_TO_EMPTY")
	for attr, want := range map[string]string{"Value": "[StoreFolder]", "After": "CostFinalize", "Sequence": "execute", "Condition": "NOT UPGRADINGPRODUCTCODE"} {
		if got := empty.attr(attr); got != want {
			t.Errorf("STORE_FOLDER_TO_EMPTY %s = %q, want %q", attr, got, want)
		}
	}
	if root.one(t, "RemoveFolder", "Directory", "StoreFolder").attr("On") != "uninstall" {
		t.Error("the store folder stays after an uninstall")
	}
}
