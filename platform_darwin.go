//go:build darwin

package main

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

func openDesktopTarget(target string) error {
	// `open` returns when LaunchServices has accepted the request. Its exit status
	// matters when launched from Finder, where stderr is deliberately hidden.
	return exec.Command("/usr/bin/open", target).Run()
}

func macOSScript(script string, args ...string) *exec.Cmd {
	// Everything after the constant -e script is argv, never AppleScript source.
	return exec.Command("/usr/bin/osascript", append([]string{"-e", script, "--"}, args...)...)
}

func chooseFolder(current string) (string, error) {
	const script = `on run argv
  try
    set initialFolder to POSIX file (item 1 of argv) as alias
    set destination to choose folder with prompt "Выберите папку для файлов FastikDrop" default location initialFolder
    return POSIX path of destination
  on error number -128
    return ""
  end try
end run`
	output, err := macOSScript(script, current).Output()
	if err != nil {
		return "", fmt.Errorf("open macOS folder chooser: %w", err)
	}
	// osascript appends one output line terminator. Do not trim whitespace from a
	// legitimate path such as a directory whose name ends with a space.
	selected := strings.TrimSuffix(string(output), "\n")
	if selected == "" {
		return "", nil
	}
	return filepath.Clean(selected), nil
}

func showDesktopError(message string) error {
	const script = `on run argv
  display alert "FastikDrop" message (item 1 of argv) as critical buttons {"OK"} default button "OK"
end run`
	return macOSScript(script, message).Run()
}
