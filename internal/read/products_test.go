package read

import (
	"strings"
	"testing"
)

// Each listed product is named, names its source and has a bundle ID, and no bundle ID belongs to
// two products.
func TestProductLists(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range append([]Product{XProtect}, Antivirus...) {
		if p.Name == "" || len(p.BundleIDs) == 0 {
			t.Errorf("product %+v has no name or no way to find it", p)
		}
		if !strings.HasPrefix(p.Source, "https://") {
			t.Errorf("product %s names no source", p.Name)
		}
		for _, key := range p.BundleIDs {
			if seen[key] {
				t.Errorf("%q is listed twice", key)
			}
			seen[key] = true
		}
	}
}
