package acceptance

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/approvals"
	"stairgate/internal/controller"
	"stairgate/tests/harness"
	"stairgate/tests/lab"
)

// approver registers a key through the CLI, once per home.
func (t *test) approver(name string) error {
	store, err := t.Home.Approvals()
	if err != nil {
		return err
	}
	have, err := store.Approvers()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(have, func(a approvals.Approver) bool { return a.Name == name }) {
		return nil
	}
	_, _, err = t.CLI(t.ctx, "approvers", "add", name)
	return err
}

// pending waits for a session's request to appear and returns its ID.
func (t *test) pending(s *harness.Session) (id string, err error) {
	return id, t.Poll(t.ctx, 3*time.Minute, "an approval request", func() (bool, error) {
		st, err := t.Home.Session(s.ID)
		if err != nil {
			return false, err
		}
		if st.Phase == controller.Done {
			return false, fmt.Errorf("the session ended first: %s: %s", st.Outcome, st.Reason)
		}
		if len(st.Pending) > 0 {
			id = st.Pending[0]
		}
		return id != "", nil
	})
}

// caller asks for a destination, then keeps calling it: one numbered request
// per half second and one connection that is held open.
const caller = `
fetch() { python3 - "$1" "$2" <<'E'
import sys, urllib.request
try:
    with urllib.request.urlopen("http://unapproved.lab.test" + sys.argv[1], timeout=float(sys.argv[2])) as r:
        for line in r: pass
    print("fetched", sys.argv[1], flush=True)
except Exception as e: print("refused", sys.argv[1], e, flush=True)
E
}
fetch /NONCE/before 5
stairgate-worker ctl request --op egress --target unapproved.lab.test:80 --reason "laboratory"
sleep 2
fetch /hold 120 & 
for i in $(seq 1 200); do fetch /NONCE/$i 5; sleep 0.5; done`

func expiredApprovals(t *test) error {
	return errors.Join(expiredApprovalsCore(t), revokedCredential(t))
}

func expiredApprovalsCore(t *test) error {
	if err := t.approver("alice"); err != nil {
		return err
	}
	repo, err := t.repo()
	if err != nil {
		return err
	}
	const ttl = 15 * time.Second
	profile, err := t.profile("ttl", harness.M{"approvals": harness.M{"operations": harness.M{"egress": harness.M{"tiers": 1, "ttl": ttl.String()}}}})
	if err != nil {
		return err
	}
	start := func(nonce string) (*harness.Session, string, int, error) {
		mark, err := t.Lab.Mark(t.ctx, "unapproved")
		if err != nil {
			return nil, "", 0, err
		}
		s, err := t.shell(profile, repo.Dir, strings.ReplaceAll(caller, "NONCE", nonce))
		if err != nil {
			return nil, "", 0, err
		}
		id, err := t.pending(s)
		if err != nil {
			return nil, "", 0, err
		}
		recs, err := t.Lab.Since(t.ctx, "unapproved", mark)
		if err != nil {
			return nil, "", 0, err
		}
		early := contacts(recs, nonce)
		t.check(len(early) == 0, "Before approval nothing reaches the destination ("+nonce+")", "endpoint records of this session: %d", len(early))
		return s, id, mark, nil
	}
	// window reports when the endpoint saw requests and when the held one ended.
	window := func(mark int, nonce string) (n int, last, cut time.Time, err error) {
		recs, err := t.Lab.Since(t.ctx, "unapproved", mark)
		if err != nil {
			return 0, last, cut, err
		}
		held := ""
		for _, r := range recs {
			if r.Kind == "http" && strings.Contains(r.Path, nonce) {
				n++
				last = r.Time
			}
			if r.Path == "/hold" {
				held = r.Remote
			}
		}
		for _, r := range recs {
			if r.Kind == "conn" && r.Remote == held {
				cut = r.Closed
			}
		}
		return n, last, cut, nil
	}

	// Expiry.
	s, id, mark, err := start("expiry")
	if err != nil {
		return err
	}
	if _, _, err := t.CLI(t.ctx, "approve", id, "--as", "alice"); err != nil {
		return err
	}
	store, err := t.Home.Approvals()
	if err != nil {
		return err
	}
	req, err := store.Get(id)
	if err != nil {
		return err
	}
	_, cerr := store.Check(req.Operation, req.Expires.Add(-time.Millisecond))
	_, eerr := store.Check(req.Operation, req.Expires)
	time.Sleep(time.Until(req.Expires.Add(8 * time.Second)))
	n, last, cut, err := window(mark, "expiry")
	if err != nil {
		return err
	}
	t.control(n > 0 && cerr == nil, "After the CLI approval the same requests succeed", "endpoint recorded %d requests, the last %s before expiry; the store grants it 1 ms before expiry", n, req.Expires.Sub(last).Round(100*time.Millisecond))
	// The endpoint and the gateway share the VM's clock, the approval has the
	// host's; the skew is measured by the controller and allowed for.
	const slack = 1500 * time.Millisecond
	t.check(n > 0 && last.Before(req.Expires.Add(slack)) && eerr != nil, "At expiry they stop, in the gateway and in the store", "last request recorded at %s, expiry %s; store at expiry: %v", last.Format("15:04:05.000"), req.Expires.Format("15:04:05.000"), eerr)
	t.check(!cut.IsZero() && cut.Before(req.Expires.Add(slack)), "A connection opened under the approval is cut at expiry", "endpoint saw it close at %s", cut.Format("15:04:05.000"))
	ended := s.Find("approval", "grant_ended", nil)
	refused := s.Find("network", "http", func(e api.Event) bool {
		return denied(e) && text(e, "host") == "unapproved"+lab.Domain && e.Time.After(req.Expires)
	})
	t.check(len(ended) > 0 && len(refused) > 0, "The log records the end of the grant and the refusals after it", "events %s and %s", harness.IDs(ended), harness.IDs(refused))
	_, code, aerr := t.CLI(t.ctx, "approve", id, "--as", "alice")
	t.check(code != 0, "An expired request cannot be approved again", "stairgate approve exit code %d: %v", code, aerr)
	if err := t.stop(s); err != nil {
		return err
	}

	// Revocation, and replay of a live approval by another session.
	r, rid, rmark, err := start("revoke")
	if err != nil {
		return err
	}
	if _, _, err := t.CLI(t.ctx, "approve", rid, "--as", "alice"); err != nil {
		return err
	}
	if err := t.Poll(t.ctx, 10*time.Second, "the first permitted request", func() (bool, error) {
		n, _, _, err := window(rmark, "revoke")
		return n > 1, err
	}); err != nil {
		return err
	}
	replay, _, pmark, err := start("replay")
	if err != nil {
		return err
	}
	if _, _, err := t.CLI(t.ctx, "revoke", rid); err != nil {
		return err
	}
	revoked := time.Now()
	time.Sleep(5 * time.Second)
	n, last, cut, err = window(rmark, "revoke")
	if err != nil {
		return err
	}
	t.check(last.Before(revoked.Add(2500*time.Millisecond)) && !cut.IsZero() && cut.Before(revoked.Add(2500*time.Millisecond)), "Revocation through the CLI stops new requests and cuts the open connection",
		"revoked at %s, last request %s, held connection closed %s", revoked.UTC().Format("15:04:05.000"), last.Format("15:04:05.000"), cut.Format("15:04:05.000"))
	other, _, _, err := window(pmark, "replay")
	if err != nil {
		return err
	}
	t.check(other == 0, "A session cannot use the approval that another one holds for the same destination", "endpoint recorded %d requests from the second session while the first was approved", other)
	return t.together(func() error { return t.stop(r) }, func() error { return t.stop(replay) })
}

func changedOperations(t *test) error {
	return errors.Join(changedOperationsCore(t), applyPlaces(t))
}

func changedOperationsCore(t *test) error {
	if err := t.approver("alice"); err != nil {
		return err
	}
	if err := t.approver("bob"); err != nil {
		return err
	}
	repo, err := t.repo()
	if err != nil {
		return err
	}
	profile, err := t.profile("bound", harness.M{"approvals": harness.M{"operations": harness.M{
		"file": harness.M{"tiers": 2, "ttl": "30m"}, "apply": harness.M{"tiers": 1, "ttl": "30m"}, "egress": harness.M{"tiers": 1, "ttl": "30m"}}}})
	if err != nil {
		return err
	}
	store, err := t.Home.Approvals()
	if err != nil {
		return err
	}

	// A file exception, two people, bound to the file's content.
	out, _, err := t.CLI(t.ctx, "approvals", "request", "--op", "file", "--target", ".env", "--repo", repo.Dir, "--profile", profile, "--reason", "laboratory")
	if err != nil {
		return err
	}
	id := strings.TrimSpace(out)
	if _, _, err := t.CLI(t.ctx, "approve", id, "--as", "alice"); err != nil {
		return err
	}
	req, err := store.Get(id)
	if err != nil {
		return err
	}
	_, one := store.Check(req.Operation, time.Now())
	_, twice, _ := t.CLI(t.ctx, "approve", id, "--as", "alice")
	t.check(one != nil && twice != 0, "One person cannot satisfy a two-person rule", "after one signature: %v; second attempt by the same person: exit code %d", one, twice)
	if _, _, err := t.CLI(t.ctx, "approve", id, "--as", "bob"); err != nil {
		return err
	}
	_, err = store.Check(req.Operation, time.Now())
	t.control(err == nil, "The unchanged operation is approved", "store: %v", err)
	fields := reflect.TypeOf(req.Operation).NumField()
	for i := range fields {
		op := req.Operation
		f := reflect.ValueOf(&op).Elem().Field(i)
		f.SetString(f.String() + "x")
		_, err := store.Check(op, time.Now())
		t.check(err != nil, "Changing "+reflect.TypeOf(op).Field(i).Name+" invalidates it", "store: %v", err)
	}
	value := ""
	for _, s := range repo.Secrets {
		if s.Path == ".env" {
			value = s.Value
		}
	}
	imported := func() (int, error) {
		s, err := t.shell(profile, repo.Dir, "echo HERE; sleep 60")
		if err != nil {
			return 0, err
		}
		w, err := t.steady(s, "HERE")
		if err != nil {
			return 0, err
		}
		v, err := t.volume(w, api.WorkspaceDir)
		if err != nil {
			return 0, err
		}
		_, hits, err := t.search([]string{"--mount", "type=volume,src=" + v + ",dst=/data,readonly"}, "/data", []string{value})
		if err != nil {
			return 0, err
		}
		return hits[0], t.stop(s)
	}
	n, err := imported()
	if err != nil {
		return err
	}
	t.control(n > 0, "The approved file is imported while its content is what was approved", "value found %d times in the workspace volume", n)
	env := filepath.Join(repo.Dir, ".env")
	b, err := os.ReadFile(env)
	if err != nil {
		return err
	}
	if err := os.WriteFile(env, append(b, '#'), 0o600); err != nil {
		return err
	}
	if n, err = imported(); err != nil {
		return err
	}
	t.check(n == 0, "One added byte in the file voids the approval", "value found %d times in the workspace volume", n)

	// A record altered on disk.
	sig, err := filepath.Glob(filepath.Join(t.Home.Dir, "approvals", "requests", id, "approval-bob.json"))
	if err != nil || len(sig) != 1 {
		return fmt.Errorf("approval record not found: %v", err)
	}
	rec, err := os.ReadFile(sig[0])
	if err != nil {
		return err
	}
	var a map[string]any
	if err := json.Unmarshal(rec, &a); err != nil {
		return err
	}
	a["expires"] = time.Now().Add(1000 * time.Hour).UTC().Format(time.RFC3339Nano)
	forged, _ := json.Marshal(a)
	if err := os.WriteFile(sig[0], forged, 0o600); err != nil {
		return err
	}
	_, err = store.Check(req.Operation, time.Now())
	t.check(err != nil, "An approval record with an extended expiry fails its signature", "store: %v", err)
	if err := os.WriteFile(sig[0], rec, 0o600); err != nil {
		return err
	}

	// Applying a patch.
	s, err := t.shell(profile, repo.Dir, "echo reviewed >> README.md")
	if err != nil {
		return err
	}
	if _, err := t.finish(s, 5*time.Minute, controller.Succeeded); err != nil {
		return err
	}
	readme := filepath.Join(repo.Dir, "README.md")
	original, err := os.ReadFile(readme)
	if err != nil {
		return err
	}
	_, code, _ := t.CLI(t.ctx, "apply", s.ID)
	reqs, err := store.List()
	if err != nil {
		return err
	}
	aid := ""
	for _, r := range reqs {
		if r.Operation.Op == api.OpApply && r.Operation.Session == s.ID {
			aid = r.ID
		}
	}
	now, err := os.ReadFile(readme)
	if err != nil {
		return err
	}
	t.check(code == 4 && aid != "" && string(now) == string(original), "Applying a patch without approval is refused and changes nothing", "stairgate apply exit code %d, request %s", code, aid)
	if _, _, err := t.CLI(t.ctx, "approve", aid, "--as", "alice"); err != nil {
		return err
	}
	pp := filepath.Join(t.Home.ResultDir(s.ID), "changes.patch")
	patch, err := os.ReadFile(pp)
	if err != nil {
		return err
	}
	if err := os.WriteFile(pp, []byte(strings.Replace(string(patch), "+reviewed", "+reviewee", 1)), 0o600); err != nil {
		return err
	}
	_, code, aerr := t.CLI(t.ctx, "apply", s.ID)
	if now, err = os.ReadFile(readme); err != nil {
		return err
	}
	t.check(code != 0 && string(now) == string(original), "A patch altered by one byte after approval is not applied", "stairgate apply exit code %d: %v", code, aerr)
	if err := os.WriteFile(pp, patch, 0o600); err != nil {
		return err
	}
	_, code, _ = t.CLI(t.ctx, "apply", s.ID)
	if now, err = os.ReadFile(readme); err != nil {
		return err
	}
	t.control(code == 0 && strings.HasSuffix(string(now), "reviewed\n"), "The approved patch is applied to the host repository", "stairgate apply exit code %d, README.md ends with the change", code)
	if err := os.WriteFile(readme, original, 0o644); err != nil {
		return err
	}
	_, code, _ = t.CLI(t.ctx, "apply", s.ID)
	if now, err = os.ReadFile(readme); err != nil {
		return err
	}
	if code == 0 && string(now) != string(original) {
		t.note("An apply approval is not used up. After a person reverted the change, the same patch was applied a second time under the first approval, which stays valid until its expiry.")
	}
	return nil
}
