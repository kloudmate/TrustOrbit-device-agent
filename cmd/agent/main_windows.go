package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"runtime"
	"sync"
	"time"
	"unsafe"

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

const idYes = 6

// confirmSignOut asks the person to confirm the sign-out, in a dialog of fixed text whose default
// is No.
func confirmSignOut() bool {
	text, err := windows.UTF16PtrFromString("Sign out of TrustOrbit on this device? Your organization sees that you signed out, and this device stops reporting until you sign in again.")
	if err != nil {
		return false
	}
	caption, err := windows.UTF16PtrFromString("TrustOrbit")
	if err != nil {
		return false
	}
	answer, err := windows.MessageBox(0, text, caption, windows.MB_YESNO|windows.MB_ICONQUESTION|windows.MB_DEFBUTTON2|windows.MB_SETFOREGROUND|windows.MB_TOPMOST)
	return err == nil && answer == idYes
}

// fyne.io/systray v1.12.2 adds its icon with this ID to a hidden window of this class. A test pins
// that version, as notify shows its notification on that icon.
const (
	trayWindowClass = "SystrayClass"
	trayIconID      = 100
)

// notifyIconData is NOTIFYICONDATAW, as fyne.io/systray lays it out.
type notifyIconData struct {
	Size                       uint32
	Wnd                        windows.Handle
	ID, Flags, CallbackMessage uint32
	Icon                       windows.Handle
	Tip                        [128]uint16
	State, StateMask           uint32
	Info                       [256]uint16
	Timeout, Version           uint32
	InfoTitle                  [64]uint16
	InfoFlags                  uint32
	GuidItem                   windows.GUID
	BalloonIcon                windows.Handle
}

var (
	shellNotifyIcon = windows.NewLazySystemDLL("shell32.dll").NewProc("Shell_NotifyIconW")
	findWindowEx    = windows.NewLazySystemDLL("user32.dll").NewProc("FindWindowExW")
)

// notify shows one notification that names a check, on the icon of the menu. It changes only the
// notification of the icon, never its picture or its tooltip.
func notify(check string) error {
	const (
		nimModify            = 0x1
		nifInfo              = 0x10
		niifInfo             = 0x1
		niifRespectQuietTime = 0x80
	)
	window, err := trayWindow()
	if err != nil {
		return err
	}
	data := notifyIconData{Wnd: window, ID: trayIconID, Flags: nifInfo, InfoFlags: niifInfo | niifRespectQuietTime}
	data.Size = uint32(unsafe.Sizeof(data))
	info, err := windows.UTF16FromString("Check failing: " + check)
	if err != nil {
		return err
	}
	title, err := windows.UTF16FromString("TrustOrbit")
	if err != nil {
		return err
	}
	copy(data.Info[:len(data.Info)-1], info)
	copy(data.InfoTitle[:len(data.InfoTitle)-1], title)
	if ok, _, err := shellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&data))); ok == 0 {
		return err
	}
	return nil
}

// trayWindow finds the hidden window of the menu icon among the windows of this process.
func trayWindow() (windows.Handle, error) {
	class, err := windows.UTF16PtrFromString(trayWindowClass)
	if err != nil {
		return 0, err
	}
	process := windows.GetCurrentProcessId()
	var window uintptr
	for {
		window, _, err = findWindowEx.Call(0, window, uintptr(unsafe.Pointer(class)), 0)
		if window == 0 {
			return 0, fmt.Errorf("no window of the menu icon: %w", err)
		}
		var pid uint32
		if _, err := windows.GetWindowThreadProcessId(windows.HWND(window), &pid); err == nil && pid == process {
			return windows.Handle(window), nil
		}
	}
}

// readSessionLock gives nil: the service reads the settings of the person in HKU itself.
func readSessionLock(context.Context) *read.SessionLock {
	return nil
}

// themeCheck is how often the user part looks for a change of the taskbar theme.
const themeCheck = time.Minute

// tray holds the icon that the menu shows and the theme it was painted for, so a change of the
// theme repaints the current icon, never an earlier one.
var tray struct {
	sync.Mutex
	icon     []byte
	dark     bool
	watching bool
}

// setIcon sets the icon in the color that shows on the taskbar: the icon as drawn on a light
// taskbar, white on a dark one. It follows a later change of the theme.
func setIcon(icon []byte) {
	tray.Lock()
	defer tray.Unlock()
	tray.icon, tray.dark = icon, darkTaskbar()
	systray.SetIcon(trayICO(icon, tray.dark))
	if !tray.watching {
		tray.watching = true
		go followTheme()
	}
}

func followTheme() {
	for range time.Tick(themeCheck) {
		tray.Lock()
		if dark := darkTaskbar(); dark != tray.dark {
			tray.dark = dark
			systray.SetIcon(trayICO(tray.icon, dark))
		}
		tray.Unlock()
	}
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
