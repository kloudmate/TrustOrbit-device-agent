package channel

import "errors"

// userPartSigner is the signer rule that the service applies to its peer. The release sets it at
// link time to its signing identity, and a test build names its test identity.
var userPartSigner string

// CheckSigners fails while the rule of the peer is empty. The service then refuses to start.
func CheckSigners() error {
	if userPartSigner == "" {
		return errors.New("the signer rule of the user part is empty")
	}
	return nil
}
