package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A build that carries a version the region refuses installs and runs, and then every sign-in and
// report fails. Each build script and the README hold the rule of versionPattern as is.
func TestBuildScriptsHoldTheVersionRule(t *testing.T) {
	rule := versionPattern.String()
	for _, name := range []string{
		"packaging/macos/build-pkg.sh",
		"packaging/windows/build-msi.ps1",
		"README.md",
	} {
		text, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(text), "'"+rule+"'") && !strings.Contains(string(text), "`"+rule+"`") {
			t.Errorf("%s does not hold the version rule %s", name, rule)
		}
	}
}

func TestVersionRule(t *testing.T) {
	for _, v := range []string{"0.1.0", "9999.9999.9999", "1.22.333"} {
		if !versionPattern.MatchString(v) {
			t.Errorf("%q is refused", v)
		}
	}
	for _, v := range []string{"0.0.202612211035", "0.1", "0.1.0.0", "v0.1.0", "0.1.0\n", "0..1", "", "٠.١.٠"} {
		if versionPattern.MatchString(v) {
			t.Errorf("%q is accepted", v)
		}
	}
}
