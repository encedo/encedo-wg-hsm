package main

import "fyne.io/fyne/v2"

// resizeForContent gives a test window the size the real one has: fixed, the
// same in every state.
func (u *ui) resizeForContent() { u.win.Resize(fyne.NewSize(windowWidth, windowHeight)) }
