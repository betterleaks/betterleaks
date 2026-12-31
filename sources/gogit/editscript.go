package gogit

import (
	"context"
	"slices"
	"time"
)

const maxMyersD = 2048

type linePair struct{ a, b int32 }

// editSearch aligns dense positive line IDs using recursive Patience LIS on
// unique common lines with a bounded linear-space Myers fallback.
type editSearch struct {
	ctx            context.Context
	deadline       time.Time
	stopped        bool
	matched        []bool
	posA, posB     []int32
	pairs, anchors []linePair
	tails, prev, v []int32
}

func (s *editSearch) diff(ctx context.Context, a, b []int32, maxID int, timeout time.Duration) ([]bool, bool) {
	s.ctx, s.stopped, s.deadline = ctx, false, time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(s.deadline) {
		s.deadline = dl
	}
	if s.expired() {
		s.ctx = nil
		return nil, false
	}
	s.matched = resize(s.matched, len(b))
	clear(s.matched)
	s.posA, s.posB, s.anchors = resize(s.posA, maxID+1), resize(s.posB, maxID+1), s.anchors[:0]
	s.diffRange(a, b, 0, len(a), 0, len(b))
	complete := !s.expired()
	s.ctx = nil
	if !complete {
		clear(s.posA)
		clear(s.posB)
		return nil, false
	}
	return s.matched, true
}

func (s *editSearch) expired() bool {
	s.stopped = s.stopped || s.ctx.Err() != nil || !time.Now().Before(s.deadline)
	return s.stopped
}

func (s *editSearch) diffRange(a, b []int32, a0, a1, b0, b1 int) {
	if s.stopped {
		return
	}
	for a0 < a1 && b0 < b1 && a[a0] == b[b0] {
		s.matched[b0] = true
		a0++
		b0++
	}
	for a0 < a1 && b0 < b1 && a[a1-1] == b[b1-1] {
		a1--
		b1--
		s.matched[b1] = true
	}
	if a0 == a1 || b0 == b1 {
		return
	}
	if a1-a0 == 1 {
		if j := slices.Index(b[b0:b1], a[a0]); j >= 0 {
			s.matched[b0+j] = true
		}
		return
	}
	if b1-b0 == 1 {
		if slices.Contains(a[a0:a1], b[b0]) {
			s.matched[b0] = true
		}
		return
	}
	if !s.patience(a, b, a0, a1, b0, b1) {
		s.myers(a, b, a0, a1, b0, b1)
	}
}

func (s *editSearch) patience(a, b []int32, a0, a1, b0, b1 int) bool {
	posA, posB := s.posA, s.posB
	clearTouched := func(endA int) {
		for k := a0; k < endA; k++ {
			posA[a[k]], posB[a[k]] = 0, 0
		}
	}
	for i := a0; i < a1; i++ {
		if i&1023 == 0 && s.expired() {
			clearTouched(i)
			return true
		}
		if id := a[i]; posA[id] == 0 {
			posA[id] = int32(i + 1)
		} else {
			posA[id] = -1
		}
	}
	for j := b0; j < b1; j++ {
		if j&1023 == 0 && s.expired() {
			clearTouched(a1)
			return true
		}
		if id := b[j]; posA[id] > 0 {
			if posB[id] == 0 {
				posB[id] = int32(j + 1)
			} else {
				posB[id] = -1
			}
		}
	}
	pairs := s.pairs[:0]
	for j := b0; j < b1; j++ {
		if id := b[j]; posB[id] == int32(j+1) {
			pairs = append(pairs, linePair{a: posA[id] - 1, b: int32(j)})
		}
	}
	s.pairs = pairs
	clearTouched(a1)
	if len(pairs) == 0 {
		return false
	}

	tails, prev := s.tails[:0], resize(s.prev, len(pairs))
	s.prev = prev
	for i, p := range pairs {
		if i&1023 == 0 && s.expired() {
			return true
		}
		lo, hi := 0, len(tails)
		for lo < hi {
			if mid := int(uint(lo+hi) >> 1); pairs[tails[mid]].a < p.a {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		prev[i] = -1
		if lo > 0 {
			prev[i] = tails[lo-1]
		}
		if lo == len(tails) {
			tails = append(tails, int32(i))
		} else {
			tails[lo] = int32(i)
		}
	}
	s.tails = tails

	lisLen, base := len(tails), len(s.anchors)
	s.anchors = slices.Grow(s.anchors, lisLen)[:base+lisLen]
	for idx, out := tails[lisLen-1], base+lisLen-1; idx >= 0; idx, out = prev[idx], out-1 {
		s.anchors[out] = pairs[idx]
	}
	curA, curB := a0, b0
	for i := base; i < base+lisLen; i++ {
		p := s.anchors[i]
		s.matched[p.b] = true
		s.diffRange(a, b, curA, int(p.a), curB, int(p.b))
		if s.stopped {
			s.anchors = s.anchors[:base]
			return true
		}
		curA, curB = int(p.a)+1, int(p.b)+1
	}
	s.anchors = s.anchors[:base]
	s.diffRange(a, b, curA, a1, curB, b1)
	return true
}

func myersStep(v []int32, offset, d, k, n, m int) int {
	x := -1
	if k > -d {
		if xl := int(v[offset+k-1]); xl >= 0 && xl < n {
			x = xl + 1
		}
	}
	if k < d {
		if xr := int(v[offset+k+1]); xr > x && xr-k <= m {
			x = xr
		}
	}
	return x
}

func (s *editSearch) myers(a, b []int32, a0, a1, b0, b1 int) {
	as, bs := a[a0:a1], b[b0:b1]
	n, m := len(as), len(bs)
	maxD := min((n+m+1)/2, maxMyersD)
	delta, odd := n-m, (n-m)&1 != 0
	offset, stride := maxD+1, 2*maxD+3
	s.v = resize(s.v, 2*stride)
	vf, vr := s.v[:stride], s.v[stride:2*stride]
	vf[offset], vr[offset] = 0, 0

	split := func(sx0, sy0, sx1, sy1 int) {
		for t := range sx1 - sx0 {
			s.matched[b0+sy0+t] = true
		}
		s.diffRange(a, b, a0, a0+sx0, b0, b0+sy0)
		s.diffRange(a, b, a0+sx1, a1, b0+sy1, b1)
	}
	for d := 1; d <= maxD; d++ {
		if d&15 == 0 && s.expired() {
			return
		}
		for k := -d; k <= d; k += 2 {
			x0 := myersStep(vf, offset, d, k, n, m)
			if x0 < 0 {
				vf[offset+k] = -1
				continue
			}
			y0 := x0 - k
			x, y := x0, y0
			for x < n && y < m && as[x] == bs[y] {
				x++
				y++
			}
			vf[offset+k] = int32(x)
			if odd {
				if kr := delta - k; kr >= -(d-1) && kr <= d-1 {
					if u := int(vr[offset+kr]); u >= 0 && x+u >= n {
						split(x0, y0, x, y)
						return
					}
				}
			}
		}
		for kr := -d; kr <= d; kr += 2 {
			u0 := myersStep(vr, offset, d, kr, n, m)
			if u0 < 0 {
				vr[offset+kr] = -1
				continue
			}
			v0 := u0 - kr
			u, v := u0, v0
			for u < n && v < m && as[n-1-u] == bs[m-1-v] {
				u++
				v++
			}
			vr[offset+kr] = int32(u)
			if !odd {
				if k := delta - kr; k >= -d && k <= d {
					if xf := int(vf[offset+k]); xf >= 0 && xf+u >= n {
						split(n-u, m-v, n-u0, m-v0)
						return
					}
				}
			}
		}
	}
}
