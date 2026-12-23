package main

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Windows Installer moves a running program away and may put a new one at its path. A rollback moves
// the old one back.
func TestProgramGone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.exe")
	moved := path + ".rbf"
	write := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("program"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	move := func(from, to string) {
		t.Helper()
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	write(path)
	own, err := readFileID(path)
	if err != nil {
		t.Fatal(err)
	}
	check := func(step string, want bool) {
		t.Helper()
		got, err := programGone(path, own)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if got != want {
			t.Errorf("%s: gone = %v, want %v", step, got, want)
		}
	}
	check("installed", false)
	move(path, moved)
	check("uninstalled", true)
	write(path)
	check("upgraded, with a new file of the same bytes", true)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	move(moved, path)
	check("rolled back", false)

	if _, err := programGone("a\x00b", own); err == nil {
		t.Error("a path that cannot be read counts as an answer")
	}
}

// Only checks in a row end the menu: not one miss, as in an upgrade that rolls back, and not a check
// that fails.
func TestWaitProgramGone(t *testing.T) {
	type answer struct {
		gone bool
		err  error
	}
	here, miss, failed := answer{}, answer{gone: true}, answer{err: errors.New("not read")}
	answers := []answer{here, miss, here, miss, failed, failed, miss, here, miss, miss}
	ticks := make(chan time.Time, len(answers)+1)
	for range len(answers) + 1 {
		ticks <- time.Time{}
	}
	close(ticks)
	checks := 0
	waitProgramGone(ticks, func() (bool, error) {
		checks++
		if checks > len(answers) {
			return false, nil
		}
		return answers[checks-1].gone, answers[checks-1].err
	})
	if checks != len(answers) {
		t.Errorf("ended after %d checks, want %d", checks, len(answers))
	}
}

const movedProgramEnv = "TRUSTORBIT_TEST_MOVED_PROGRAM"

// A process whose program file moves away while it runs ends by itself, as after an uninstall in the
// session of another person. The child is a copy of this test program that moves its own file.
func TestTheUserPartEndsWhenItsProgramMoves(t *testing.T) {
	if os.Getenv(movedProgramEnv) != "" {
		programCheck = 20 * time.Millisecond
		ended := make(chan struct{})
		go followProgram(slog.New(slog.NewTextHandler(io.Discard, nil)), func() { close(ended) })
		select {
		case <-ended:
			t.Fatal("ended with its program in place")
		case <-time.After(20 * programCheck):
		}
		path, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, path+".rbf"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Fatal("still running 10 s after its program moved")
		}
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(t.TempDir(), "program.exe")
	if err := os.WriteFile(program, data, 0o700); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(program, "-test.run=^TestTheUserPartEndsWhenItsProgramMoves$")
	child.Env = append(os.Environ(), movedProgramEnv+"=1")
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
