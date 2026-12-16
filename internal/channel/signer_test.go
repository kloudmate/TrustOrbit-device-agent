package channel

import "testing"

// The service refuses to start while the signer rule of its peer is empty.
func TestCheckSigners(t *testing.T) {
	saved := userPartSigner
	defer func() { userPartSigner = saved }()
	userPartSigner = ""
	if CheckSigners() == nil {
		t.Error("an empty signer rule passed")
	}
	userPartSigner = `identifier "com.kloudmate.trustorbit.agent.user"`
	if err := CheckSigners(); err != nil {
		t.Error(err)
	}
}
