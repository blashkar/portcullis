package core

import (
	"strings"
	"unicode/utf8"

	"github.com/blashkar/portcullis/internal/redact"
)

// A blob is binary data a server sends base64-encoded, but it can carry
// text, labeled as anything. These decide how much of it to treat as text.
//
// minReadable is the share of a blob, in percent, that must be readable
// for it to be treated as text and rewritten when a secret is found in it.
// It is a deliberate limit: text with more junk than that in it is already
// badly mangled, while images, audio and other binary data come nowhere
// near it. Below it, the blob is never altered, but its readable stretches
// are still checked.
const minReadable = 70

// window is the size, in bytes, of the stretches of a mostly unreadable
// blob that are judged readable or not on their own.
const window = 256

// readable returns how many bytes of b belong to characters a person
// reads: valid UTF-8, and not control characters other than tab, line
// feed and carriage return.
func readable(b []byte) int {
	n := 0
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if readableRune(r, size) {
			n += size
		}
		i += size
	}
	return n
}

func mostlyReadable(b []byte) bool {
	return len(b) > 0 && readable(b)*100 >= minReadable*len(b)
}

// blobText returns the text in a blob, for the checks to read: all its
// readable characters if the blob is mostly readable, so that bytes that
// aren't UTF-8 or control characters scattered in it can't split a phrase;
// otherwise its readable stretches, one to a line. ok is false if there is
// none, as for an ordinary image or sound.
func blobText(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	if utf8.Valid(b) && readable(b) == len(b) {
		return string(b), true
	}
	if mostlyReadable(b) {
		return keepReadable(b), true
	}
	runs := readableRuns(b)
	return strings.Join(runs, "\n"), len(runs) > 0
}

// readableRuns returns the stretches of b made of readable windows. A
// single unreadable window between two readable ones joins them, with its
// readable characters, so a phrase isn't cut where a window ends.
func readableRuns(b []byte) []string {
	n := (len(b) + window - 1) / window
	ok := make([]bool, n)
	for i := range ok {
		ok[i] = mostlyReadable(b[i*window : min((i+1)*window, len(b))])
	}
	var runs []string
	for i := 0; i < n; {
		if !ok[i] {
			i++
			continue
		}
		j := i + 1
		for j < n && (ok[j] || j+1 < n && ok[j+1]) {
			j++
		}
		runs = append(runs, keepReadable(b[i*window:min(j*window, len(b))]))
		i = j
	}
	return runs
}

// keepReadable returns the readable characters of b.
func keepReadable(b []byte) string {
	var s strings.Builder
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if readableRune(r, size) {
			s.Write(b[i : i+size])
		}
		i += size
	}
	return s.String()
}

// redactBlob redacts the secrets in a blob that is text or mostly
// readable, changing only them: the stretches between bytes that aren't
// UTF-8 are redacted each on its own, and those bytes are kept, so a
// Latin-1 file keeps its accented letters. It returns nil if nothing
// changed. A blob under minReadable is never altered; a secret found in
// its readable stretches is counted in unredacted instead.
func redactBlob(r *redact.Redactor, b []byte, counts, unredacted redact.Counts) []byte {
	if len(b) == 0 {
		return nil
	}
	if !utf8.Valid(b) && !mostlyReadable(b) {
		for _, run := range readableRuns(b) {
			_, c := r.String(run)
			unredacted.Add(c)
		}
		return nil
	}
	var out []byte
	changed := false
	for i := 0; i < len(b); {
		j := i
		for j < len(b) {
			r, size := utf8.DecodeRune(b[j:])
			if r == utf8.RuneError && size == 1 {
				break
			}
			j += size
		}
		seg, c := r.String(string(b[i:j]))
		if len(c) > 0 {
			counts.Add(c)
			changed = true
		}
		out = append(out, seg...)
		if j < len(b) {
			out = append(out, b[j]) // the byte that isn't UTF-8, as it was
			j++
		}
		i = j
	}
	if !changed {
		return nil
	}
	return out
}

// readableRune reports whether r, decoded from size bytes, is a character
// a person reads: valid, and not a control character other than tab, line
// feed and carriage return.
func readableRune(r rune, size int) bool {
	if r == utf8.RuneError && size == 1 {
		return false
	}
	return r >= 0x20 && r != 0x7f || r == '\t' || r == '\n' || r == '\r'
}
