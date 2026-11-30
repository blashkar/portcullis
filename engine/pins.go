package engine

import (
	"github.com/blashkar/portcullis/internal/core"
	"github.com/blashkar/portcullis/internal/pin"
)

// Pins is where approved tool definitions are kept. By default an Engine
// uses the config's pin file, read and written as the portcullis binary
// does; ReadOnlyPins uses a reviewed file it never writes.
type Pins struct {
	store  core.PinStore
	seen   func(server string) (bool, error) // whether the server was ever pinned; nil: always seen
	reload func() (bool, error)
}

func filePins(s *pin.Store) *Pins {
	p := &Pins{store: s, reload: func() (bool, error) { return s.Modified(), nil }}
	if s.Mode() == pin.HoldAfterFirst {
		p.seen = func(server string) (bool, error) { return s.Seen(server, nil) }
	}
	return p
}

// ReadOnlyPins uses the pin file at path as a reviewed list of approved
// definitions. Nothing is pinned on first sight: a tool the file doesn't
// approve, or whose definition differs from the approved one, is held.
// The file is never written, so it can live on a read-only filesystem. It
// is read again when it changes; a version that can't be read or isn't
// valid is ignored, keeping what was approved before. A file that can't be
// read now is an error.
func ReadOnlyPins(path string) (*Pins, error) {
	r, err := pin.OpenReadOnly(path)
	if err != nil {
		return nil, err
	}
	return &Pins{store: r, reload: r.Reload}, nil
}
