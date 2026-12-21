package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image/png"
	"os"
	"strings"
	"testing"

	"github.com/kloudmate/trustorbit-device-agent/internal/menu"
)

// ShellExecute runs files and programs too, so the user part opens only web addresses.
func TestOpenURLTakesOnlyWebAddresses(t *testing.T) {
	good := []string{
		"https://app.example.test/o/org_1/devices/own",
		"http://127.0.0.1:52811/aGVsbG8",
		"https://github.com/kloudmate/trustorbit-device-agent/blob/develop/docs/published-list.md",
	}
	for _, address := range good {
		if _, err := webAddress(address); err != nil {
			t.Errorf("%q refused: %v", address, err)
		}
	}
	bad := []string{
		`C:\Windows\System32\cmd.exe`,
		"file:///C:/Windows/System32/cmd.exe",
		"file://server/share/run.exe",
		"ftp://example.test/run.exe",
		"search-ms://query=run",
		"calc.exe",
		"ms-settings:privacy",
		"javascript:alert(1)",
		"https:example.test",
		"https://",
		"https://person:secret@app.example.test/",
		`\\server\share\run.exe`,
		"",
	}
	for _, address := range bad {
		if _, err := webAddress(address); err == nil {
			t.Errorf("%q taken as a web address", address)
		}
	}
}

func TestTaskbarTheme(t *testing.T) {
	cases := []struct {
		light uint64
		err   error
		dark  bool
	}{
		{0, nil, true},
		{1, nil, false},
		{0, errors.New("no value"), true},
	}
	for _, c := range cases {
		if got := taskbarIsDark(c.light, c.err); got != c.dark {
			t.Errorf("taskbarIsDark(%d, %v) = %v, want %v", c.light, c.err, got, c.dark)
		}
	}
}

// Each icon is black on a light taskbar and white on a dark one, and the icon file holds the PNG.
func TestTrayIcon(t *testing.T) {
	for _, c := range []struct {
		icon menu.Icon
		dark bool
	}{{menu.IconPlain, false}, {menu.IconPlain, true}, {menu.IconWarning, false}, {menu.IconWarning, true}} {
		icon, dark := c.icon.PNG(), c.dark
		ico := trayICO(icon, dark)
		var header [3]uint16
		if err := binary.Read(bytes.NewReader(ico), binary.LittleEndian, &header); err != nil {
			t.Fatal(err)
		}
		if header != [3]uint16{0, 1, 1} {
			t.Fatalf("icon header %v", header)
		}
		size := binary.LittleEndian.Uint32(ico[6+8:])
		offset := binary.LittleEndian.Uint32(ico[6+12:])
		if int(offset+size) != len(ico) {
			t.Fatalf("icon entry of %d bytes at %d in %d", size, offset, len(ico))
		}
		img, err := png.Decode(bytes.NewReader(ico[offset:]))
		if err != nil {
			t.Fatal(err)
		}
		if ico[6] != byte(img.Bounds().Dx()) || ico[7] != byte(img.Bounds().Dy()) {
			t.Errorf("icon entry size %dx%d, PNG %v", ico[6], ico[7], img.Bounds())
		}
		var drawn int
		for y := img.Bounds().Min.Y; y < img.Bounds().Max.Y; y++ {
			for x := img.Bounds().Min.X; x < img.Bounds().Max.X; x++ {
				r, g, b, a := img.At(x, y).RGBA()
				if a == 0 {
					continue
				}
				drawn++
				white := r == 0xffff && g == 0xffff && b == 0xffff
				black := r == 0 && g == 0 && b == 0
				if (dark && !white) || (!dark && !black) {
					t.Fatalf("dark taskbar %v: pixel (%d, %d) is %d %d %d", dark, x, y, r, g, b)
				}
			}
		}
		if drawn == 0 {
			t.Errorf("dark taskbar %v: the icon draws nothing", dark)
		}
	}
}

// notify finds the icon of the menu by the window class and the icon ID of this version of
// fyne.io/systray. A new version needs both checked again in its source.
func TestNotifyKnowsTheTrayVersion(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(mod), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "fyne.io/systray" {
			if fields[1] != "v1.12.2" {
				t.Errorf("fyne.io/systray is %s: check trayWindowClass and trayIconID against its source", fields[1])
			}
			return
		}
	}
	t.Error("go.mod names no fyne.io/systray")
}
