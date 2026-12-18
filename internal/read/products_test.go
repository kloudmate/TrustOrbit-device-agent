package read

import (
	"strings"
	"testing"
)

func TestMatchesDisplayName(t *testing.T) {
	keePass := Product{DisplayNames: []string{"KeePass Password Safe"}}
	onePassword := Product{DisplayNames: []string{"1Password"}}
	cases := []struct {
		product Product
		name    string
		want    bool
	}{
		{keePass, "KeePass Password Safe", true},
		{keePass, "keepass password safe 2.57", true},
		{keePass, "KeePass Password Safe 2.57.1", true},
		{keePass, "KeePass Password Safe Portable", false},
		{keePass, "KeePass Password Safe ", false},
		{keePass, "KeePass", false},
		{onePassword, "1Password", true},
		{onePassword, "1Password 8", true},
		{onePassword, "1Password CLI", false},
		{onePassword, "1Password8", false},
		{onePassword, "", false},
	}
	for _, c := range cases {
		if got := c.product.MatchesDisplayName(c.name); got != c.want {
			t.Errorf("%q: %v, want %v", c.name, got, c.want)
		}
	}
}

// Each listed product is named, names its source and is found on at least one system, and no
// bundle ID or display name belongs to two products.
func TestProductLists(t *testing.T) {
	for _, list := range [][]Product{PasswordManagers, append([]Product{XProtect}, Antivirus...)} {
		seen := map[string]bool{}
		for _, p := range list {
			if p.Name == "" || len(p.BundleIDs)+len(p.DisplayNames) == 0 {
				t.Errorf("product %+v has no name or no way to find it", p)
			}
			if !strings.HasPrefix(p.Source, "https://") {
				t.Errorf("product %s names no source", p.Name)
			}
			for _, key := range append(append([]string{}, p.BundleIDs...), p.DisplayNames...) {
				if seen[key] {
					t.Errorf("%q is listed twice", key)
				}
				seen[key] = true
			}
		}
	}
}
