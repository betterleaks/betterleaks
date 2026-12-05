package codec

import (
	"fmt"
)

// startEnd represents the start and end of some data. It mainly exists as a
// helper when referencing the values
type startEnd struct {
	start int
	end   int
}

// overlaps returns true if two startEnds overlap
func (s startEnd) overlaps(o startEnd) bool {
	return o.start <= s.end && o.end >= s.start
}

// merge takes two start/ends and returns a single one that encompasses both
func (s startEnd) merge(o startEnd) startEnd {
	return startEnd{
		min(s.start, o.start),
		max(s.end, o.end),
	}
}

// String returns a string representation for clearer debugging
func (s startEnd) String() string {
	return fmt.Sprintf("[%d,%d]", s.start, s.end)
}
