package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/blashkar/portcullis/internal/config"
	"github.com/blashkar/portcullis/internal/pin"
)

type pinOptions struct {
	configPath string
	file       string
	all        bool
}

func newPinCmd() *cobra.Command {
	var opts pinOptions
	cmd := &cobra.Command{
		Use:   "pin",
		Short: "Review and approve tool, prompt and resource definitions",
		Long: `portcullis serve pins each tool's, prompt's and resource's definition on
its server's first run. If a server later changes one, such as a tool's
description or schema, or adds a new one, it is held back until you review
it and approve it. These commands do that; a running serve picks up approvals
within a few seconds.

Tools go by their names. Prompts go by prompt:<name> and resources by
resource@<server>:<uri>. resource:<uri> also names a resource when only one
server's is in the pin file.

pin diff ends each definition with the command that approves it, naming its
hash: pin approve <name>@<hash> approves that definition only, and refuses if
the server has offered another since. A bare name approves whatever is
waiting at that moment.`,
		Example: `  portcullis pin list
  portcullis pin diff fs__read_file
  portcullis pin approve fs__read_file@sha256:9b74c9...
  portcullis pin approve fs__read_file
  portcullis pin approve prompt:docs__summarize resource@notes:notes://meeting`,
	}
	pf := cmd.PersistentFlags()
	pf.StringVarP(&opts.configPath, "config", "c", "portcullis.yaml", "config file, used to find the pin file")
	pf.StringVar(&opts.file, "file", "", "pin file (default: the one in the config file)")

	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List pinned definitions and changes waiting for approval",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return runPinList(cmd.OutOrStdout(), opts)
			},
		},
		&cobra.Command{
			Use:   "diff [name...]",
			Short: "Show what changed in definitions waiting for approval",
			RunE: func(cmd *cobra.Command, args []string) error {
				return runPinDiff(cmd.OutOrStdout(), opts, args)
			},
		},
	)
	approve := &cobra.Command{
		Use:   "approve [name[@hash]...]",
		Short: "Approve the definitions waiting for approval",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPinApprove(cmd.OutOrStdout(), opts, args)
		},
	}
	approve.Flags().BoolVar(&opts.all, "all", false, "approve everything waiting for approval")
	cmd.AddCommand(approve)
	return cmd
}

// openPins opens an existing pin file; it never creates one.
func openPins(opts pinOptions) (*pin.Store, error) {
	path := opts.file
	if path == "" {
		cfg, err := config.Load(opts.configPath)
		if err != nil {
			return nil, fmt.Errorf("finding the pin file (or pass --file): %w", err)
		}
		if path = cfg.PinsPath(); path == "" {
			return nil, fmt.Errorf("%s turns pinning off", opts.configPath)
		}
	}
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("no pin file at %s: %w", path, err)
	}
	return pin.Open(path, pin.TrustNew), nil
}

func runPinList(out io.Writer, opts pinOptions) error {
	store, err := openPins(opts)
	if err != nil {
		return err
	}
	entries, err := store.Entries()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATUS\tAPPROVED\tCHANGE SEEN")
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		e := entries[name]
		status, approved, seen := "approved", "-", "-"
		if !e.Approved.IsZero() {
			approved = e.Approved.Local().Format(time.DateTime)
		}
		if e.Server == "" && pin.KindOf(name) == pin.KindResource {
			status = "legacy (no server)"
		}
		if e.Pending != nil {
			seen = e.Pending.Seen.Local().Format(time.DateTime)
			status = "changed: waiting"
			if e.Hash == "" {
				status = "new: waiting"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", clean(name), status, approved, seen)
	}
	return tw.Flush()
}

func runPinDiff(out io.Writer, opts pinOptions, names []string) error {
	store, err := openPins(opts)
	if err != nil {
		return err
	}
	entries, err := store.Entries()
	if err != nil {
		return err
	}
	if len(names) == 0 {
		for _, name := range slices.Sorted(maps.Keys(entries)) {
			if entries[name].Pending != nil {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			fmt.Fprintln(out, "nothing is waiting for approval")
			return nil
		}
	}
	names, err = resolveKeys(entries, names)
	if err != nil {
		return err
	}
	var errs []error
	for i, name := range names {
		e := entries[name]
		if e == nil || e.Pending == nil {
			errs = append(errs, fmt.Errorf("%s: nothing waiting for approval", name))
			continue
		}
		if i > 0 {
			fmt.Fprintln(out)
		}
		var old []string
		legacy := entries[pin.LegacyKey(name)]
		switch {
		case e.Definition != nil:
			old = e.Definition.Lines()
			fmt.Fprintf(out, "%s: changed (seen %s)\n", clean(name), e.Pending.Seen.Local().Format(time.DateTime))
		case legacy != nil && legacy.Server == "" && legacy.Definition != nil:
			// Approved before servers were part of a resource's key: show
			// what was approved then.
			old = legacy.Definition.Lines()
			fmt.Fprintf(out, "%s: new for this server; compared with %s, approved for any server (seen %s)\n",
				clean(name), clean(pin.LegacyKey(name)), e.Pending.Seen.Local().Format(time.DateTime))
		default:
			fmt.Fprintf(out, "%s: new (seen %s)\n", clean(name), e.Pending.Seen.Local().Format(time.DateTime))
		}
		for _, line := range pin.Trim(pin.Diff(old, e.Pending.Definition.Lines()), 3) {
			fmt.Fprintln(out, clean(line))
		}
		if arg, ok := pin.ShellArg(name + "@" + e.Pending.Hash); ok {
			fmt.Fprintf(out, "approve this definition with: portcullis pin approve %s\n", arg)
		} else {
			fmt.Fprintln(out, "its name has characters that can't be shown safely, so no command is suggested; approve it in the dashboard")
		}
	}
	return errors.Join(errs...)
}

func runPinApprove(out io.Writer, opts pinOptions, names []string) error {
	if len(names) == 0 && !opts.all {
		return errors.New("name what to approve, or pass --all")
	}
	if len(names) > 0 && opts.all {
		return errors.New("name what to approve or pass --all, not both")
	}
	store, err := openPins(opts)
	if err != nil {
		return err
	}
	if opts.all {
		approved, err := store.Approve(nil)
		for i := range approved {
			approved[i] = clean(approved[i])
		}
		if len(approved) > 0 {
			fmt.Fprintf(out, "approved %s\n", strings.Join(approved, ", "))
		} else if err == nil {
			fmt.Fprintln(out, "nothing is waiting for approval")
		}
		return err
	}
	entries, err := store.Entries()
	if err != nil {
		return err
	}
	var errs []error
	for _, arg := range names {
		key, hash := pin.SplitApproval(arg)
		resolved, err := resolveKeys(entries, []string{key})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		key = resolved[0]
		e := entries[key]
		if e == nil || e.Pending == nil {
			errs = append(errs, fmt.Errorf("%s: nothing waiting for approval", clean(key)))
			continue
		}
		// A bare name approves what is waiting now, which may not be what
		// a person reviewed; name the hash to approve only that.
		bare := hash == ""
		if bare {
			hash = e.Pending.Hash
		}
		ok, err := store.ApproveHash(key, hash)
		switch {
		case err != nil:
			return errors.Join(append(errs, err)...)
		case !ok && bare:
			errs = append(errs, fmt.Errorf("%s: the definition waiting for approval changed just now; run portcullis pin diff again", clean(key)))
		case !ok:
			errs = append(errs, fmt.Errorf("%s: the definition waiting for approval isn't %s; run portcullis pin diff again to see what is", clean(key), hash))
		default:
			fmt.Fprintf(out, "approved %s (%s)\n", clean(key), hash)
		}
	}
	return errors.Join(errs...)
}

// resolveKeys returns names with each resource:<uri> replaced by the one
// resource@<server>:<uri> key for that URI, if there is one. If several
// servers' are there, it refuses and lists them; if none, the name stays.
func resolveKeys(entries map[string]*pin.Entry, names []string) ([]string, error) {
	out := make([]string, 0, len(names))
	for _, name := range names {
		uri, legacy := strings.CutPrefix(name, pin.KindResource+":")
		if !legacy {
			out = append(out, name)
			continue
		}
		var keys []string
		for key := range entries {
			if _, u, ok := pin.SplitResourceKey(key); ok && u == uri {
				keys = append(keys, key)
			}
		}
		slices.Sort(keys)
		// The servers' keys first: an old entry under name itself is
		// only what was approved before servers were part of the key.
		switch len(keys) {
		case 0:
			out = append(out, name)
		case 1:
			out = append(out, keys[0])
		default:
			for i := range keys {
				keys[i] = clean(keys[i])
			}
			return nil, fmt.Errorf("%s is offered by more than one server; name one of %s", clean(name), strings.Join(keys, ", "))
		}
	}
	return out, nil
}
