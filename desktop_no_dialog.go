//go:build !darwin

package main

// Non-macOS distributions retain their visible terminal for startup errors.
func showDesktopError(message string) error { return nil }
