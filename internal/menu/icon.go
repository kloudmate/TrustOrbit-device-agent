package menu

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
)

// Icon names one of the two icons of the menu.
type Icon int

const (
	// IconPlain is a ring with a dot.
	IconPlain Icon = iota
	// IconWarning is the same ring with a "!" in place of the dot.
	IconWarning
)

// IconSize is the side of each icon in pixels: twice the size of the menu bar, for sharp screens.
const IconSize = 44

// PNG draws the icon black on clear. macOS takes it as a template icon and draws it in the color
// of the menu bar. Windows paints it white on a dark taskbar.
func (icon Icon) PNG() []byte {
	img := image.NewNRGBA(image.Rect(0, 0, IconSize, IconSize))
	for y := range IconSize {
		for x := range IconSize {
			if inRing(x, y) || (icon == IconWarning && inMark(x, y)) || (icon != IconWarning && inDot(x, y)) {
				img.Set(x, y, color.NRGBA{A: 255})
			}
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		panic("menu icon not drawn: " + err.Error())
	}
	return out.Bytes()
}

const center = float64(IconSize-1) / 2

// The inner radius of the ring bounds the space for the dot and the mark.
const ringInner, ringOuter = 14.0, 19.0

func inRing(x, y int) bool {
	d := math.Hypot(float64(x)-center, float64(y)-center)
	return d >= ringInner && d <= ringOuter
}

func inDot(x, y int) bool {
	return math.Hypot(float64(x)-center, float64(y)-center) <= 5
}

// inMark draws the "!": a rounded bar above a round point, both inside the ring, with a gap of 3
// pixels between them so the point stays apart at the size of the menu bar.
func inMark(x, y int) bool {
	dx, dy := float64(x)-center, float64(y)-center
	barTop, barBottom := -9.0, 1.0
	nearest := math.Min(math.Max(dy, barTop), barBottom)
	if math.Hypot(dx, dy-nearest) <= 2.5 {
		return true
	}
	return math.Hypot(dx, dy-8.5) <= 2.75
}
