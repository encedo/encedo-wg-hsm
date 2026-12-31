//go:build !darwin

package main

import "fyne.io/fyne/v2"

// trayIcon: the application's own icon, whatever the state - only the macOS
// menu bar wants a template image.
func trayIcon(bool) fyne.Resource { return appIcon }
