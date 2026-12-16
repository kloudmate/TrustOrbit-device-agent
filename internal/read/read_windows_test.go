package read

import (
	"encoding/binary"
	"testing"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// smbiosTable builds a RawSMBIOSData answer: a BIOS structure, a System Information structure with
// the UUID bytes, and the end structure. The strings are made up, like the UUID.
func smbiosTable(major, minor byte, uuid []byte) []byte {
	bios := append([]byte{0, 0x12, 0x00, 0x00, 1, 2, 0, 0xF0, 3, 0x0F, 0, 0, 0, 0, 0, 0, 0, 0}, "Vendor\x00Version\x00\x00"...)
	system := []byte{1, 0x1B, 0x01, 0x00, 1, 2, 3, 4}
	system = append(system, uuid...)
	system = append(system, 6, 0, 0)
	system = append(system, "Maker\x00Model\x00Version\x00Serial\x00\x00"...)
	end := []byte{127, 4, 0xFF, 0xFF, 0, 0}
	data := append(append(append([]byte{}, bios...), system...), end...)
	header := []byte{0, major, minor, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(header[4:], uint32(len(data)))
	return append(header, data...)
}

var rawUUID = []byte{0x3D, 0x2C, 0x1B, 0x4A, 0x6F, 0x5E, 0x7B, 0x4A, 0x8C, 0x9D, 0x0E, 0x1F, 0x2A, 0x3B, 0x4C, 0x5D}

func TestSMBIOSUUID(t *testing.T) {
	cases := map[string]struct {
		table []byte
		want  string
	}{
		"SMBIOS 3.4, first fields little-endian": {smbiosTable(3, 4, rawUUID), "4A1B2C3D-5E6F-4A7B-8C9D-0E1F2A3B4C5D"},
		"SMBIOS 2.6, first fields little-endian": {smbiosTable(2, 6, rawUUID), "4A1B2C3D-5E6F-4A7B-8C9D-0E1F2A3B4C5D"},
		"SMBIOS 2.5, bytes as stored":            {smbiosTable(2, 5, rawUUID), "3D2C1B4A-6F5E-7B4A-8C9D-0E1F2A3B4C5D"},
		"UUID not present":                       {smbiosTable(3, 4, bytesOf(0xFF)), ""},
		"UUID not set":                           {smbiosTable(3, 4, bytesOf(0x00)), ""},
	}
	for name, c := range cases {
		got, err := smbiosUUID(c.table)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v, want %q", name, got, err, c.want)
		}
	}
	// The serial number in the strings of the table never reaches the UUID.
	if got, _ := smbiosUUID(smbiosTable(3, 4, rawUUID)); len(got) != 36 {
		t.Errorf("uuid %q", got)
	}
}

func TestSMBIOSUUIDRefusesBrokenTables(t *testing.T) {
	good := smbiosTable(3, 4, rawUUID)
	noSystem := smbiosTable(3, 4, rawUUID)
	noSystem[8+0x12+len("Vendor\x00Version\x00\x00")] = 2
	if got, err := smbiosUUID(noSystem); got != "" || err != nil {
		t.Errorf("a table without System Information gave %q %v, want none", got, err)
	}
	longer := append([]byte{}, good...)
	binary.LittleEndian.PutUint32(longer[4:], uint32(len(good)))
	unterminated := append([]byte{}, good[:8+0x12+4]...)
	binary.LittleEndian.PutUint32(unterminated[4:], uint32(len(unterminated)-8))
	overrun := append([]byte{}, good...)
	overrun[9] = 0xF0
	for name, table := range map[string][]byte{
		"empty":                       nil,
		"short header":                good[:6],
		"length past the table":       longer,
		"strings that do not end":     unterminated,
		"structure past the table":    overrun,
		"structure shorter than four": append(append([]byte{}, good[:9]...), 2, 0, 0, 0, 0, 0),
	} {
		if name == "structure shorter than four" {
			binary.LittleEndian.PutUint32(table[4:], uint32(len(table)-8))
		}
		if _, err := smbiosUUID(table); err == nil {
			t.Errorf("%s: passed", name)
		}
	}
}

func bytesOf(b byte) []byte {
	out := make([]byte, 16)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestOSOf(t *testing.T) {
	home := versionValues{Major: 10, Minor: 0, Build: "26300", UBR: 7462, Edition: "CoreSingleLanguage", NativeMachine: machineAMD64}
	got, err := osOf(home)
	if err != nil {
		t.Fatal(err)
	}
	if got.Family != report.Windows || got.Version != "10.0" || got.Build != "26300.7462" || got.Arch != report.X64 ||
		got.Edition == nil || *got.Edition != "CoreSingleLanguage" {
		t.Errorf("os %+v", got)
	}
	arm := home
	arm.NativeMachine = machineARM64
	if got, err := osOf(arm); err != nil || got.Arch != report.ARM64 {
		t.Errorf("arm64: %+v %v", got, err)
	}
	noEdition := home
	noEdition.Edition = ""
	if got, err := osOf(noEdition); err != nil || got.Edition != nil {
		t.Errorf("no edition: %+v %v", got, err)
	}
	x86 := home
	x86.NativeMachine = 0x14C
	if _, err := osOf(x86); err == nil {
		t.Error("a 32-bit machine passed")
	}
	badBuild := home
	badBuild.Build = ""
	if _, err := osOf(badBuild); err == nil {
		t.Error("an empty build passed")
	}
}

// A report built from the OS of a Windows laptop with no edition puts os.edition on notRead.
func TestOSOfBuildsAReport(t *testing.T) {
	o, err := osOf(versionValues{Major: 10, Build: "19045", UBR: 6456, NativeMachine: machineAMD64})
	if err != nil {
		t.Fatal(err)
	}
	r, err := report.Build(report.BuildInput{AgentVersion: "0.1.0", Reads: report.Reads{OS: o}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range r.NotRead {
		found = found || f == report.FieldOSEdition
	}
	if !found {
		t.Errorf("notRead %v holds no os.edition", r.NotRead)
	}
}
