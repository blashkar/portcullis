package pin

import (
	"regexp"
	"strings"
	"unicode"
)

// plainArg is what a shell reads as one word as it is.
var plainArg = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

// ShellArg returns key quoted for a POSIX shell, for a command suggested to
// a person, or ok false if it holds characters no command should be
// suggested with: control, invisible or other unprintable ones. Keys hold
// a server's own text, a tool's name or a resource's URI, so a suggested
// command mustn't run anything but what it says.
func ShellArg(key string) (arg string, ok bool) {
	if key == "" {
		return "", false
	}
	for _, r := range key {
		if r != ' ' && (!unicode.IsPrint(r) || unicode.Is(unicode.Cf, r)) {
			return "", false
		}
	}
	if plainArg.MatchString(key) {
		return key, true
	}
	return "'" + strings.ReplaceAll(key, "'", `'\''`) + "'", true
}

// hashForm is a hash as Hash makes it.
var hashForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// SplitApproval splits an argument of the form <key>@<hash> at its last
// "@", only if a hash as Hash makes it follows; otherwise hash is "" and
// key is arg. Keys can hold "@" themselves, as resource keys do.
func SplitApproval(arg string) (key, hash string) {
	i := strings.LastIndex(arg, "@")
	if i > 0 && hashForm.MatchString(arg[i+1:]) {
		return arg[:i], arg[i+1:]
	}
	return arg, ""
}
