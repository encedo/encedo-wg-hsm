package main

import (
	_ "embed"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

//go:embed lock-open.svg
var lockOpenSVG []byte

// A themed resource is what Fyne hands to macOS as a template image: the menu
// bar draws it white or black, as its other icons (hem-ssh-agent's tray, the
// owner's choice for both). The padlock closed while the tunnel is up.
var (
	trayUp   = theme.NewThemedResource(fyne.NewStaticResource("lock.svg", lockSVG))
	trayDown = theme.NewThemedResource(fyne.NewStaticResource("lock-open.svg", lockOpenSVG))
)

func trayIcon(connected bool) fyne.Resource {
	if connected {
		return trayUp
	}
	return trayDown
}
