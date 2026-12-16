package read

import "strings"

// placeholderUUIDs are values that boards ship with in place of a unique UUID.
var placeholderUUIDs = map[string]bool{
	"03000200-0400-0500-0006-000700080009": true,
	"00020003-0004-0005-0006-000700080009": true,
	"12345678-1234-5678-90AB-CDDEEFAABBCC": true,
}

// placeholderUUID tells whether a UUID in upper case is a known placeholder, or one digit repeated,
// such as all zeros or all F.
func placeholderUUID(uuid string) bool {
	digits := strings.ReplaceAll(uuid, "-", "")
	return placeholderUUIDs[uuid] || strings.Count(digits, digits[:1]) == len(digits)
}
