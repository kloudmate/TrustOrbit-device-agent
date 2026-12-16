package read

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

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
	if uuid, err := ioregUUID([]byte(`+-o Mac  <class IOPlatformExpertDevice, id 0x1>
    { "model" = <"Mac"> }`)); uuid != "" || err != nil {
		t.Errorf("a device without a UUID gave %q %v, want none", uuid, err)
	}
	if _, err := ioregUUID([]byte(``)); err == nil {
		t.Error("an empty answer passed")
	}
}

// A pipe or a folder in place of a preference file is refused at once, never waited on.
func TestReadFileTakesOnlyARegularFile(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "com.apple.screensaver.plist")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.plist")
	if err := os.Symlink(pipe, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{pipe, link, dir} {
		done := make(chan error, 1)
		go func() {
			_, err := liveMac{}.readFile(path, maxPlistBytes)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s was read", filepath.Base(path))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("reading %s blocked", filepath.Base(path))
		}
	}
	file := filepath.Join(dir, "prefs.plist")
	if err := os.WriteFile(file, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := (liveMac{}).readFile(file, 5); string(data) != "12345" || err != nil {
		t.Errorf("a file within its bound gave %q %v", data, err)
	}
	if _, err := (liveMac{}).readFile(file, 4); err == nil {
		t.Error("a file past its bound was read")
	}
}

func TestCommandIsBounded(t *testing.T) {
	out, err := liveMac{}.command(context.Background(), "/bin/sh", "-c", "printf ok; exit 3")
	if err != nil || out.exit != 3 || string(out.stdout) != "ok" {
		t.Errorf("exit and output %+v %v", out, err)
	}
	if _, err := (liveMac{}).command(context.Background(), "/bin/sh", "-c", "head -c 2000000 /dev/zero"); err == nil {
		t.Error("an output past its bound was taken")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := (liveMac{}).command(ctx, "/bin/sleep", "5"); err == nil {
		t.Error("a program past its time gave a result")
	}
	if _, err := (liveMac{}).command(context.Background(), "/usr/bin/false-"+strings.Repeat("x", 8)); err == nil {
		t.Error("a missing program gave a result")
	}
}
