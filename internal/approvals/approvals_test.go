package approvals

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"stairgate/internal/api"
)

func key(b byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = b
	return ed25519.NewKeyFromSeed(seed)
}

func pub(b byte) ed25519.PublicKey { return key(b).Public().(ed25519.PublicKey) }

var operation = api.Operation{
	Op: api.OpEgress, Target: "a.test:443", Repository: "/r", Environment: "preproduction",
	Session: "s1", Agent: "a1", Policy: "sha256:00", State: "x",
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// setup registers alice (key 1) and bob (key 2) and requests operation.
func setup(t *testing.T, tiers int) (s *Store, dir, id string, now time.Time) {
	t.Helper()
	dir = t.TempDir()
	s = must[*Store](t)(Open(dir))
	for name, k := range map[string]byte{"alice": 1, "bob": 2} {
		if err := s.AddApprover(name, pub(k)); err != nil {
			t.Fatal(err)
		}
	}
	r := must[*Request](t)(s.Request(operation, api.ApprovalRule{Tiers: tiers, TTL: time.Hour}, "because"))
	return s, dir, r.ID, time.Now()
}

func denied(t *testing.T, s *Store, op api.Operation, now time.Time) {
	t.Helper()
	if g, err := s.Check(op, now); err == nil {
		t.Errorf("granted %+v", g)
	}
}

func TestSingleTierAndExpiry(t *testing.T) {
	s, _, id, now := setup(t, 1)
	denied(t, s, operation, now)
	must[*Request](t)(s.Approve(id, "alice", key(1), now))
	g := must[*api.Grant](t)(s.Check(operation, now.Add(time.Hour-1)))
	if g.ID != id || g.Operation != operation || !g.Expires.Equal(now.Add(time.Hour)) {
		t.Errorf("%+v", g)
	}
	denied(t, s, operation, now.Add(time.Hour))
	denied(t, s, operation, now.Add(-1)) // clock set back
}

func TestTwoTiers(t *testing.T) {
	s, _, id, now := setup(t, 2)
	r := must[*Request](t)(s.Approve(id, "alice", key(1), now))
	if r.Status != Pending {
		t.Error(r.Status)
	}
	denied(t, s, operation, now)
	if _, err := s.Approve(id, "alice", key(1), now); err == nil {
		t.Error("alice approved twice")
	}
	later := now.Add(20 * time.Minute)
	if r = must[*Request](t)(s.Approve(id, "bob", key(2), later)); r.Status != Approved {
		t.Error(r.Status, r.Problem)
	}
	if g := must[*api.Grant](t)(s.Check(operation, later)); !g.Expires.Equal(now.Add(time.Hour)) {
		t.Error("expiry does not run from the first approval")
	}
	denied(t, s, operation, now.Add(time.Minute)) // before bob approved
}

func TestSecondApprovalAfterExpiry(t *testing.T) {
	s, _, id, now := setup(t, 2)
	must[*Request](t)(s.Approve(id, "alice", key(1), now))
	if _, err := s.Approve(id, "bob", key(2), now.Add(time.Hour)); err == nil {
		t.Error("completed an expired request")
	}
}

func TestReplay(t *testing.T) {
	s, dir, id, now := setup(t, 1)
	must[*Request](t)(s.Approve(id, "alice", key(1), now))
	for name, change := range map[string]func(*api.Operation){
		"op":          func(o *api.Operation) { o.Op = api.OpFile },
		"target":      func(o *api.Operation) { o.Target = "b.test:443" },
		"repository":  func(o *api.Operation) { o.Repository = "/q" },
		"environment": func(o *api.Operation) { o.Environment = "production" },
		"session":     func(o *api.Operation) { o.Session = "s2" },
		"agent":       func(o *api.Operation) { o.Agent = "a2" },
		"policy":      func(o *api.Operation) { o.Policy = "sha256:01" },
		"state":       func(o *api.Operation) { o.State = "y" },
		"boundary":    func(o *api.Operation) { o.Session, o.Agent = "s", "1a1" },
	} {
		t.Run(name, func(t *testing.T) {
			other := operation
			change(&other)
			denied(t, s, other, now)

			// Copying the signed approval to the other request must not help.
			r := must[*Request](t)(s.Request(other, api.ApprovalRule{Tiers: 1, TTL: time.Hour}, ""))
			b := must[[]byte](t)(os.ReadFile(filepath.Join(dir, "requests", id, "approval-alice.json")))
			if err := os.WriteFile(filepath.Join(dir, "requests", r.ID, "approval-alice.json"), b, 0o600); err != nil {
				t.Fatal(err)
			}
			denied(t, s, other, now)
		})
	}
}

func TestTampering(t *testing.T) {
	edit := func(file string, change func(map[string]any)) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			p := filepath.Join(dir, file)
			var m map[string]any
			if err := json.Unmarshal(must[[]byte](t)(os.ReadFile(p)), &m); err != nil {
				t.Fatal(err)
			}
			change(m)
			if err := os.WriteFile(p, must[[]byte](t)(json.Marshal(m)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	const approval, request = "approval-alice.json", "request.json"
	later := time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
	for name, tamper := range map[string]func(*testing.T, string){
		"expiry":        edit(approval, func(m map[string]any) { m["expires"] = later }),
		"time":          edit(approval, func(m map[string]any) { m["time"] = later }),
		"approver":      edit(approval, func(m map[string]any) { m["approver"] = "bob" }),
		"no signature":  edit(approval, func(m map[string]any) { delete(m, "signature") }),
		"unknown field": edit(approval, func(m map[string]any) { m["status"] = "approved" }),
		"ttl":           edit(request, func(m map[string]any) { m["rule"].(map[string]any)["ttl"] = 5 * time.Hour }),
		"tiers":         edit(request, func(m map[string]any) { m["rule"].(map[string]any)["tiers"] = 2 }),
		"digest":        edit(request, func(m map[string]any) { m["digest"] = "sha256:00" }),
		"request ID":    edit(request, func(m map[string]any) { m["id"] = "req-00000000000000000000" }),
		"truncated": func(t *testing.T, dir string) {
			if err := os.Truncate(filepath.Join(dir, approval), 20); err != nil {
				t.Fatal(err)
			}
		},
		"symlink": func(t *testing.T, dir string) {
			p := filepath.Join(dir, approval)
			if err := errors.Join(os.Rename(p, filepath.Join(dir, "moved")), os.Symlink("moved", p)); err != nil {
				t.Fatal(err)
			}
		},
		"renamed to bob": func(t *testing.T, dir string) {
			if err := os.Rename(filepath.Join(dir, approval), filepath.Join(dir, "approval-bob.json")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, dir, id, now := setup(t, 1)
			must[*Request](t)(s.Approve(id, "alice", key(1), now))
			must[*api.Grant](t)(s.Check(operation, now))
			tamper(t, filepath.Join(dir, "requests", id))
			denied(t, s, operation, now)
			denied(t, s, operation, now.Add(2*time.Minute))
			if l := must[[]*Request](t)(s.List()); len(l) != 1 || l[0].Status == Approved {
				t.Errorf("listed as %+v", l)
			}
		})
	}
}

// One approval must not become enough when the stored rule is weakened.
func TestLoweredTiers(t *testing.T) {
	s, dir, id, now := setup(t, 2)
	must[*Request](t)(s.Approve(id, "alice", key(1), now))
	p := filepath.Join(dir, "requests", id, "request.json")
	b := must[[]byte](t)(os.ReadFile(p))
	lowered := strings.Replace(string(b), `"tiers":2`, `"tiers":1`, 1)
	if lowered == string(b) {
		t.Fatal("nothing replaced")
	}
	if err := os.WriteFile(p, []byte(lowered), 0o600); err != nil {
		t.Fatal(err)
	}
	denied(t, s, operation, now)
}

func TestRevokeAndDeny(t *testing.T) {
	for status, end := range map[string]func(*Store, string) error{
		Revoked: func(s *Store, id string) error { return s.Revoke(id, "alice") },
		Denied:  func(s *Store, id string) error { return s.Deny(id, "alice") },
	} {
		s, _, id, now := setup(t, 1)
		must[*Request](t)(s.Approve(id, "alice", key(1), now))
		for range 2 {
			if err := end(s, id); err != nil {
				t.Fatal(err)
			}
		}
		denied(t, s, operation, now)
		if r := must[*Request](t)(s.Get(id)); r.Status != status || !r.Closed() {
			t.Error(r.Status)
		}
		if _, err := s.Approve(id, "bob", key(2), now); err == nil {
			t.Error("approved a closed request")
		}
		// Asking again starts from nothing.
		r := must[*Request](t)(s.Request(operation, api.ApprovalRule{Tiers: 1, TTL: time.Hour}, ""))
		if r.ID == id || r.Status != Pending {
			t.Errorf("%+v", r)
		}
		denied(t, s, operation, now)
	}
}

func TestApproverKeys(t *testing.T) {
	s, dir, id, now := setup(t, 2)
	if err := s.AddApprover("alias", pub(1)); err == nil {
		t.Error("registered one key twice")
	}
	if err := s.AddApprover("ALICE", pub(3)); err == nil {
		t.Error("registered a name that differs only in case")
	}
	// Even if the directory says otherwise, one key counts once.
	b := must[[]byte](t)(json.Marshal(Approver{"alias", "reg-x", pub(1)}))
	if err := os.WriteFile(filepath.Join(dir, "approvers", "alias.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	r := must[*Request](t)(s.Approve(id, "alice", key(1), now))
	if _, err := s.Approve(id, "alias", key(1), now); err == nil {
		t.Error("one key approved both tiers")
	}
	a := Approval{Approver: "alias", Registration: "reg-x", Time: clean(now), Expires: clean(now).Add(time.Hour)}
	a.Signature = ed25519.Sign(key(1), signedBytes(id, r.Digest, r.Rule, a))
	if err := s.create("requests/"+id+"/approval-alias.json", a); err != nil {
		t.Fatal(err)
	}
	denied(t, s, operation, now)
}

func TestWrongKeyAndUnknownApprover(t *testing.T) {
	s, _, id, now := setup(t, 1)
	mixed := append(append(ed25519.PrivateKey{}, key(3)[:32]...), pub(1)...) // claims alice's public half
	for name, k := range map[string]ed25519.PrivateKey{"alice": key(2), "carol": key(3), "../alice": key(1), "bob": nil} {
		if _, err := s.Approve(id, name, k, now); err == nil {
			t.Errorf("%s approved", name)
		}
	}
	if _, err := s.Approve(id, "alice", mixed, now); err == nil {
		t.Error("a mismatched key pair approved")
	}
	denied(t, s, operation, now)
}

func TestRemovedApprover(t *testing.T) {
	s, _, id, now := setup(t, 1)
	must[*Request](t)(s.Approve(id, "alice", key(1), now))
	if err := s.RemoveApprover("alice"); err != nil {
		t.Fatal(err)
	}
	denied(t, s, operation, now)
	if err := s.AddApprover("alice", pub(1)); err != nil {
		t.Fatal(err)
	}
	denied(t, s, operation, now) // the old approval stays dead
}

func TestInputValidation(t *testing.T) {
	s, dir, _, now := setup(t, 1)
	outside := filepath.Join(dir, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", ".", "..", "../outside", "req-../../outside", "req-0000000000000000000G", "req-00000000000000000000\n", "/etc"} {
		_, err1 := s.Get(id)
		_, err2 := s.Approve(id, "alice", key(1), now)
		if err1 == nil || err2 == nil || s.Deny(id, "x") == nil || s.Revoke(id, "x") == nil {
			t.Errorf("accepted ID %q", id)
		}
	}
	if e := must[[]os.DirEntry](t)(os.ReadDir(outside)); len(e) != 0 {
		t.Error("wrote outside requests")
	}
	if err := s.Revoke("req-00000000000000000000", "x"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	rule := api.ApprovalRule{Tiers: 1, TTL: time.Hour}
	for _, target := range []string{"", "a\x1b[2J", "a\nb", "a\xff", "a\u202eb", strings.Repeat("a", maxField+1)} {
		op := operation
		op.Target = target
		if _, err := s.Request(op, rule, ""); err == nil {
			t.Errorf("accepted target %q", target)
		}
		denied(t, s, op, now)
	}
	for _, r := range []api.ApprovalRule{{}, {Tiers: 3, TTL: 1}, {Tiers: 1}, {Tiers: 1, TTL: -1}, {Tiers: 1, TTL: maxTTL + 1}} {
		if _, err := s.Request(operation, r, ""); err == nil {
			t.Errorf("accepted rule %+v", r)
		}
	}
	op := operation
	op.Target = "z.test:443"
	if r := must[*Request](t)(s.Request(op, rule, "a\x1b[2J\xffb"+strings.Repeat("c", 5000))); !printable(r.Reason) || len(r.Reason) > maxReason {
		t.Errorf("reason %q", r.Reason)
	}
}

func TestRequestIsIdempotent(t *testing.T) {
	s, dir, id, now := setup(t, 1)
	rule := api.ApprovalRule{Tiers: 1, TTL: time.Hour}
	if r := must[*Request](t)(s.Request(operation, rule, "again")); r.ID != id {
		t.Error("a pending request was duplicated")
	}
	if _, err := s.Request(operation, api.ApprovalRule{Tiers: 2, TTL: time.Hour}, ""); err == nil {
		t.Error("a pending request was reused under another rule")
	}
	must[*Request](t)(s.Approve(id, "alice", key(1), now.Add(-2*time.Hour)))
	if r := must[*Request](t)(s.Request(operation, rule, "")); r.ID == id {
		t.Error("an expired request was reused")
	}

	op := operation
	op.Session = "concurrent"
	ids := make([]string, 16)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			other, err := Open(dir) // as another process would
			if err != nil {
				t.Error(err)
				return
			}
			r, err := other.Request(op, rule, "")
			if err != nil {
				t.Error(err)
				return
			}
			ids[i] = r.ID
		})
	}
	wg.Wait()
	for _, got := range ids {
		if got != ids[0] {
			t.Fatal("concurrent requests were duplicated")
		}
	}
}

func TestConcurrentApproval(t *testing.T) {
	_, dir, id, now := setup(t, 2)
	var mu sync.Mutex
	won := map[string]int{}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			s, err := Open(dir)
			if err != nil {
				t.Error(err)
				return
			}
			name, k := "alice", key(1)
			if i%2 == 1 {
				name, k = "bob", key(2)
			}
			if _, err := s.Approve(id, name, k, now.Add(time.Duration(i)*time.Millisecond)); err == nil {
				mu.Lock()
				won[name]++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if won["alice"] != 1 || won["bob"] != 1 {
		t.Errorf("approvals: %v", won)
	}
	s := must[*Store](t)(Open(dir))
	must[*api.Grant](t)(s.Check(operation, now.Add(time.Second)))
}

func TestPermissions(t *testing.T) {
	s, dir, id, now := setup(t, 1)
	must[*Request](t)(s.Approve(id, "alice", key(1), now))
	err := filepath.Walk(dir, func(p string, st os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if want := map[bool]os.FileMode{true: 0o700, false: 0o600}[st.IsDir()]; st.Mode().Perm() != want {
			t.Errorf("%s is %v", p, st.Mode())
		}
		if strings.HasPrefix(st.Name(), ".tmp") {
			t.Errorf("left %s behind", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
