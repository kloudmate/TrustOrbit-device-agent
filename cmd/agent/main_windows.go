package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/draw"
	"image/png"
	"net/url"
	"runtime"
	"sync"
	"time"

	"fyne.io/systray"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/kloudmate/trustorbit-device-agent/internal/read"
)

// openURL opens a web address in the default browser of the person. It takes only an absolute
// http or https address, as ShellExecute would also run a file or a program.
func openURL(address string) error {
	u, err := webAddress(address)
	if err != nil {
		return err
	}
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(u)
	if err != nil {
		return err
	}
	// ShellExecute needs COM on the thread that calls it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE); err != nil {
		return err
	}
	defer windows.CoUninitialize()
	return windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL)
}

// webAddress gives the address again in its parsed form, or an error unless it is an absolute http
// or https address with a host.
func webAddress(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil {
		return "", err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Opaque != "" || u.User != nil {
		return "", errors.New("not a web address")
	}
	return u.String(), nil
}

// readSessionLock gives nil: the service reads the settings of the person in HKU itself.
func readSessionLock(context.Context) *read.SessionLock {
	return nil
}

// themeCheck is how often the user part looks for a change of the taskbar theme.
const themeCheck = time.Minute

var watchTheme sync.Once

// setIcon sets the icon in the color that shows on the taskbar: the icon as drawn on a light
// taskbar, white on a dark one. It follows a later change of the theme.
func setIcon(icon []byte) {
	dark := darkTaskbar()
	systray.SetIcon(trayICO(icon, dark))
	watchTheme.Do(func() {
		go func() {
			for range time.Tick(themeCheck) {
				if now := darkTaskbar(); now != dark {
					dark = now
					systray.SetIcon(trayICO(icon, dark))
				}
			}
		}()
	})
}

// darkTaskbar tells whether the taskbar of the person is dark. Without the value, it counts as
// dark, the default of Windows.
func darkTaskbar() bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return true
	}
	defer key.Close()
	light, _, err := key.GetIntegerValue("SystemUsesLightTheme")
	return taskbarIsDark(light, err)
}

func taskbarIsDark(light uint64, err error) bool {
	return err != nil || light == 0
}

// trayICO gives the icon file of the notification area: the PNG, white on a dark taskbar, wrapped
// in an icon file, as the notification area takes one.
func trayICO(icon []byte, dark bool) []byte {
	if dark {
		icon = whiten(icon)
	}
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
	return ico.Bytes()
}

// whiten paints each pixel of the PNG white and keeps its alpha.
func whiten(icon []byte) []byte {
	src, err := png.Decode(bytes.NewReader(icon))
	if err != nil {
		panic("menu icon is no PNG: " + err.Error())
	}
	img := image.NewNRGBA(src.Bounds())
	draw.Draw(img, img.Bounds(), src, src.Bounds().Min, draw.Src)
	for i := 0; i < len(img.Pix); i += 4 {
		if img.Pix[i+3] != 0 {
			img.Pix[i], img.Pix[i+1], img.Pix[i+2] = 255, 255, 255
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		panic("menu icon not drawn: " + err.Error())
	}
	return out.Bytes()
}
