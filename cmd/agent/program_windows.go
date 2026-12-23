package main

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// programCheck is how often the user part looks for its own program at its installed path.
var programCheck = time.Minute

// programGoneChecks is how many checks in a row must miss the program. An upgrade that fails moves
// the old program away and then back, so one miss is no proof.
const programGoneChecks = 2

// fileID names one file of a volume. A rename keeps it, and no other file gets it while the program
// runs from that file.
type fileID struct {
	volume, high, low uint32
}

// followProgram calls quit once an uninstall or an upgrade took the program of this process from
// its installed path. Windows Installer cannot close a user part in the session of another person:
// it moves the running program away. The service refuses a user part that runs from another path,
// so such a menu is of no use. The state of the service plays no part here, so a service that is
// stopped or crashed never ends the menu.
func followProgram(logger *slog.Logger, quit func()) {
	path, err := os.Executable()
	if err != nil {
		logger.Warn("program not followed", "cause", "path")
		return
	}
	own, err := readFileID(path)
	if err != nil {
		logger.Warn("program not followed", "cause", "file")
		return
	}
	waitProgramGone(time.Tick(programCheck), func() (bool, error) { return programGone(path, own) })
	logger.Info("user part stopped", "cause", "program_gone")
	quit()
}

// waitProgramGone returns when programGoneChecks checks in a row find the program gone. A check that
// fails is no proof, and starts the count again.
func waitProgramGone(ticks <-chan time.Time, gone func() (bool, error)) {
	missed := 0
	for range ticks {
		if yes, err := gone(); err != nil || !yes {
			missed = 0
			continue
		}
		if missed++; missed == programGoneChecks {
			return
		}
	}
}

// programGone tells whether the path has no file, or another file than the own one.
func programGone(path string, own fileID) (bool, error) {
	id, err := readFileID(path)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return id != own, nil
}

// readFileID opens the file for its attributes only and shares every access, so it never holds up
// the installer.
func readFileID(path string) (fileID, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fileID{}, err
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return fileID{}, err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fileID{}, err
	}
	return fileID{volume: info.VolumeSerialNumber, high: info.FileIndexHigh, low: info.FileIndexLow}, nil
}
