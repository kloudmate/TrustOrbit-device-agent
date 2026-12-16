package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"image/png"

	"fyne.io/systray"
	"golang.org/x/sys/windows"

	"github.com/kloudmate/trustorbit-device-agent/internal/read"
)

// openURL opens an address in the default browser of the person.
func openURL(address string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(address)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL)
}

// readSessionLock gives nil: the service reads the settings of the person in HKU itself.
func readSessionLock(context.Context) *read.SessionLock {
	return nil
}

// setIcon wraps the PNG in an icon file, as the notification area takes one.
func setIcon(icon []byte) {
	size, err := png.DecodeConfig(bytes.NewReader(icon))
	if err != nil || size.Width > 255 || size.Height > 255 {
		panic("menu icon is no small PNG")
	}
	var ico bytes.Buffer
	header := []uint16{0, 1, 1}
	entry := struct {
		Width, Height, Colors, Reserved uint8
		Planes, Bits                    uint16
		Size, Offset                    uint32
	}{Width: uint8(size.Width), Height: uint8(size.Height), Planes: 1, Bits: 32, Size: uint32(len(icon)), Offset: 6 + 16}
	if err := binary.Write(&ico, binary.LittleEndian, header); err != nil {
		panic("menu icon not built: " + err.Error())
	}
	if err := binary.Write(&ico, binary.LittleEndian, entry); err != nil {
		panic("menu icon not built: " + err.Error())
	}
	ico.Write(icon)
	systray.SetIcon(ico.Bytes())
}
