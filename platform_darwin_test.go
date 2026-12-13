//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Exercise the real osascript boundary without displaying a chooser in CI. The
// same argv bridge carries paths to chooseFolder and text to startup dialogs.
func TestMacOSScriptPreservesPathAsData(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, `Фото "quoted" & (1 + 0) & 'single' `)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const script = `on run argv
  return POSIX path of (POSIX file (item 1 of argv) as alias)
end run`
	output, err := macOSScript(script, dir).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(output), dir+"/\n"; got != want {
		t.Fatalf("folder argument was altered: got %q, want %q", got, want)
	}
}

func TestMacOSScriptPreservesMessageAsData(t *testing.T) {
	const script = `on run argv
  return item 1 of argv
end run`
	const message = "--quoted \"text\" & (1 / 0)\nСообщение"
	output, err := macOSScript(script, message).Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(output) != message+"\n" {
		t.Fatalf("message argument was altered: %q", output)
	}
}
