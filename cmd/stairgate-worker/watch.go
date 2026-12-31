package main

import (
	"time"

	"stairgate/internal/api"
)

const watchTick = time.Second

// watchdog decides when a silent gateway counts as lost. It counts its own
// ticks rather than wall time, because a paused worker sees no ticks. If far
// more time than ticks has passed, the worker was frozen or starved, and the
// gateway gets one further full timeout, once per silence.
type watchdog struct {
	last   time.Time
	silent int
	graced bool
}

func (w *watchdog) beat(now time.Time) { *w = watchdog{last: now} }

func (w *watchdog) tick(now time.Time) (lost bool) {
	if w.silent++; time.Duration(w.silent)*watchTick < api.HeartbeatTimeout {
		return false
	}
	if !w.graced && now.Sub(w.last) > api.HeartbeatTimeout+5*watchTick {
		w.graced, w.silent = true, 0
		return false
	}
	return true
}
