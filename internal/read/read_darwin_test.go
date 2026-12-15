package read

import "testing"

func TestIORegUUID(t *testing.T) {
	recorded := []byte(`+-o J314sAP  <class IOPlatformExpertDevice, id 0x100000213, registered, matched, active, busy 0 (2 ms), retain 34>
    {
      "IOPlatformSerialNumber" = "XXXXXXXXXX"
      "IOPlatformUUID" = "4A1B2C3D-5E6F-4A7B-8C9D-0E1F2A3B4C5D"
      "model" = <"MacBookPro18,3">
    }
`)
	uuid, err := ioregUUID(recorded)
	if err != nil || uuid != "4A1B2C3D-5E6F-4A7B-8C9D-0E1F2A3B4C5D" {
		t.Errorf("uuid %q, %v", uuid, err)
	}
	if _, err := ioregUUID([]byte(`{ "model" = <"Mac"> }`)); err == nil {
		t.Error("an answer without a UUID gave one")
	}
}
