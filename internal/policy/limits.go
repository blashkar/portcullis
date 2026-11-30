package policy

import (
	"sync"
	"time"
)

// Whom a rate limit counts for.
const (
	PerGlobal = "global"
	PerCaller = "caller"
	PerTask   = "task"
)

// maxPrincipals caps the callers or tasks a rule keeps a rate limit for.
// Past it, a limiter is dropped only once its window is empty, when it
// would allow a full window anyway; if none is, a new caller or task is
// rate-limited, so rotating names can't get around a limit.
const maxPrincipals = 4096

// limiters is a rule's rate limit, kept per caller or task, or once for
// every call.
type limiters struct {
	proto *limiter // the limit, and the global count
	per   string

	mu sync.Mutex
	m  map[string]*limiter
	// full is when the first kept limiter goes idle, after a sweep found
	// none to drop: until then a new caller or task is refused without
	// sweeping again, so rotating names can't make every call scan them.
	full time.Time
}

func newLimiters(l *limiter, per string) *limiters {
	if per == "" {
		per = PerGlobal
	}
	return &limiters{proto: l, per: per, m: map[string]*limiter{}}
}

func (ls *limiters) String() string {
	s := ls.proto.String()
	if ls.per != PerGlobal {
		s += " per " + ls.per
	}
	return s
}

// allow records a call at now and reports whether it is within the limit.
func (ls *limiters) allow(c Call, now time.Time) bool {
	var key string
	switch ls.per {
	case PerGlobal:
		return ls.proto.allow(now)
	case PerCaller:
		key = c.Caller
	case PerTask:
		// Tasks are kept per caller too, so one caller can't use another's
		// task name to share, or use up, its budget.
		key = c.Caller + "\x00" + c.Task
	}
	// The event is recorded under ls.mu, so a sweep can't drop the limiter
	// between finding it and counting the call.
	ls.mu.Lock()
	defer ls.mu.Unlock()
	l, ok := ls.get(key, now)
	if !ok {
		return false
	}
	return l.allow(now)
}

// get returns the limiter for key, making one if there's room. ls.mu must
// be held.
func (ls *limiters) get(key string, now time.Time) (*limiter, bool) {
	if l, ok := ls.m[key]; ok {
		return l, true
	}
	if len(ls.m) >= maxPrincipals {
		if now.Before(ls.full) {
			return nil, false
		}
		var first time.Time // when the first live limiter goes idle
		for k, l := range ls.m {
			at := l.idleAt()
			if !now.Before(at) {
				delete(ls.m, k)
			} else if first.IsZero() || at.Before(first) {
				first = at
			}
		}
		if len(ls.m) >= maxPrincipals {
			ls.full = first
			return nil, false
		}
	}
	l := &limiter{n: ls.proto.n, per: ls.proto.per, unit: ls.proto.unit}
	ls.m[key] = l
	return l, true
}

// idleAt returns when no event will be left inside the window: when the
// limiter would allow a full window again.
func (l *limiter) idleAt() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.times) == 0 {
		return time.Time{}
	}
	return l.times[len(l.times)-1].Add(l.per)
}
