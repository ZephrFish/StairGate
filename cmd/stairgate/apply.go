package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"stairgate/internal/approvals"
	"stairgate/internal/controller"
	"stairgate/internal/evidence"
)

func cmdApply(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("apply", flag.ContinueOnError)
	ack := f.Bool("ack-deferred", false, "confirm that files which run later outside the sandbox were reviewed")
	as := f.String("as", "", "approver to sign as, if there are several")
	key := f.String("key", "", "private key file of the approver")
	pos, _, err := parse(f, args)
	if err != nil {
		return err
	}
	id, err := one(pos, "session")
	if err != nil {
		return err
	}
	req, err := h.Apply(a.ctx, id, operator(), *ack)
	if !errors.Is(err, controller.ErrNeedsApproval) {
		if err == nil {
			a.logf("applied to the work tree, not committed")
		}
		return err
	}
	if a.json || !terminal() || !isTerminal(os.Stdout) {
		a.logf("to approve it: stairgate approve %s --as NAME, then repeat this command", req)
		return withCode(exitApproval, "%w: request %s", err, req) // scripts read the ID from the end
	}
	if err := a.approveApply(h, id, req, *as, *key, ack); err != nil {
		return err
	}
	if _, err = h.Apply(a.ctx, id, operator(), *ack); err == nil {
		a.logf("applied to the work tree, not committed")
	}
	return err
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// approveApply shows a patch and signs the request to apply it, if the person
// at the terminal agrees. The signature is the same as that of approve.
func (a *app) approveApply(h *controller.Home, session, req, as, key string, ack *bool) error {
	store, err := h.Approvals()
	if err != nil {
		return err
	}
	name, signer, err := signerFor(h, store, req, as, key)
	if err != nil {
		return withCode(exitApproval, "approval required for request %s: %w", req, err)
	}
	st, patch, err := h.Patch(session)
	if err != nil {
		return err
	}
	if st.Blocked {
		return withCode(exitDenied, "%w: the patch contains sensitive data", controller.ErrDenied)
	}
	// What is signed must be what is shown.
	r, err := store.Get(req)
	if err != nil {
		return err
	}
	if r.Operation.Session != session || !strings.HasPrefix(r.Operation.State, st.Patch+"+") {
		return errors.New("the request is not about this patch")
	}
	a.showPatch(patch)
	fmt.Fprintf(a.out, "\nFiles changed by %s: %d. Repository: %s\n", st.Agent, st.Changes, st.Repository)
	if bytes.Contains(patch, []byte("\nGIT binary patch\n")) {
		fmt.Fprintln(a.out, "The patch changes binary files, which cannot be reviewed here.")
	}
	in := bufio.NewReader(os.Stdin)
	if len(st.Deferred) > 0 && !*ack {
		fmt.Fprintln(a.out, "These files run later, outside the sandbox:")
		for _, p := range st.Deferred {
			fmt.Fprintf(a.out, "  %q\n", p)
		}
		if ok, err := a.confirm(in, "Have you read them? [y/N] "); err != nil || !ok {
			return declined(err)
		}
		*ack = true
	}
	if ok, err := a.confirm(in, fmt.Sprintf("Approve and apply as %s? [y/N] ", name)); err != nil || !ok {
		return declined(err)
	}
	if r, err = store.Approve(req, name, signer, time.Now()); err != nil {
		return err
	}
	if r.Status != approvals.Approved {
		return withCode(exitApproval, "%d of %d approvals: another approver has to run stairgate approve %s", len(r.Approvals), r.Rule.Tiers, req)
	}
	return nil
}

func declined(err error) error {
	if err != nil {
		return err
	}
	return withCode(exitApproval, "nothing was approved or applied")
}

// signerFor finds who signs: the approver named, or the only one whose key is
// at hand and who has not signed yet.
func signerFor(h *controller.Home, store *approvals.Store, req, as, key string) (string, ed25519.PrivateKey, error) {
	if as == "" {
		all, err := store.Approvers()
		if err != nil {
			return "", nil, err
		}
		if len(all) == 0 {
			return "", nil, errors.New("nobody can approve yet: run stairgate approvers add NAME, then repeat this command")
		}
		r, err := store.Get(req)
		if err != nil {
			return "", nil, err
		}
		signed := map[string]bool{}
		for _, x := range r.Approvals {
			signed[x.Approver] = true
		}
		var able []string
		for _, x := range all {
			if _, err := os.Stat(approverKey(h, key, x.Name)); err == nil && !signed[x.Name] {
				able = append(able, x.Name)
			}
		}
		if len(able) != 1 {
			return "", nil, errors.New("repeat this command with --as NAME, and --key FILE if the key is elsewhere")
		}
		as = able[0]
	}
	k, err := loadApproverKey(approverKey(h, key, as))
	return as, k, err
}

// loadApproverKey never creates a key.
func loadApproverKey(path string) (ed25519.PrivateKey, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	return evidence.LoadOrCreateKey(path)
}

// showPatch prints a patch in colour. The text goes through the safe writer, so
// that nothing in it can control the terminal or hide.
func (a *app) showPatch(patch []byte) {
	colour := os.Getenv("NO_COLOR") == ""
	for line := range strings.Lines(string(patch)) {
		code := ""
		switch {
		case !colour:
		case strings.HasPrefix(line, "diff "):
			code = "1"
		case strings.HasPrefix(line, "@@"):
			code = "36"
		case strings.HasPrefix(line, "+"):
			code = "32"
		case strings.HasPrefix(line, "-"):
			code = "31"
		}
		if code != "" {
			fmt.Fprintf(os.Stdout, "\x1b[%sm", code)
		}
		fmt.Fprint(a.out, strings.TrimSuffix(line, "\n"))
		if code != "" {
			fmt.Fprint(os.Stdout, "\x1b[0m")
		}
		fmt.Fprintln(os.Stdout)
	}
}

// confirm asks a question. Anything but y or yes means no.
func (a *app) confirm(in *bufio.Reader, question string) (bool, error) {
	fmt.Fprint(a.out, question)
	answer := make(chan string, 1)
	go func() {
		s, _ := in.ReadString('\n') // at the end of input: no
		answer <- s
	}()
	select {
	case <-a.ctx.Done():
		fmt.Fprintln(a.out)
		return false, a.ctx.Err()
	case s := <-answer:
		s = strings.ToLower(strings.TrimSpace(s))
		return s == "y" || s == "yes", nil
	}
}
