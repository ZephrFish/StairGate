// Package approvals records human decisions about single operations.
//
// Layout of the host-only state directory:
//
//	lock                                 flock taken by every writer
//	approvers/<name>.json                registered public keys
//	requests/<id>/request.json           what is being asked for
//	requests/<id>/approval-<name>.json   one signature
//	requests/<id>/denied.json, revoked.json
//
// Records of a request are created whole and exclusively, then never changed
// or removed. Readers take no lock: each file is complete once visible, and
// denial and revocation are read after the approvals they cancel.
//
// An approval is an ed25519 signature over the request ID, the operation
// digest, the tier rule, the approver's name and registration, the approval
// time and the expiry. Status is always derived from the files, never stored.
// Signatures stop anyone who can write to the directory from inventing an
// approval. They cannot stop such a person from registering an approver, or
// from deleting a denial or revocation, so the directory must be writable by
// the operator only.
package approvals

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"stairgate/internal/api"
)

var (
	// ErrNotApproved means no request grants the operation now. Any other
	// error from Check must be treated the same way.
	ErrNotApproved = errors.New("approvals: operation is not approved")
	ErrNotFound    = errors.New("approvals: no such request")
)

// Status of a request, derived at the time of reading.
const (
	Pending  = "pending"
	Approved = "approved"
	Denied   = "denied"
	Revoked  = "revoked"
	Expired  = "expired"
	Invalid  = "invalid" // a record failed verification; Problem says which
)

// Request is a request and its state when it was read.
type Request struct {
	ID        string           `json:"id"`
	Operation api.Operation    `json:"operation"`
	Digest    string           `json:"digest"` // of Operation
	Rule      api.ApprovalRule `json:"rule"`
	Reason    string           `json:"reason"` // written by the agent; untrusted
	Created   time.Time        `json:"created"`

	Status    string     `json:"status"`
	Problem   string     `json:"problem,omitempty"`
	Approvals []Approval `json:"approvals"`
	Expires   time.Time  `json:"expires,omitzero"` // zero until someone approves
}

// Closed reports whether the request can no longer become an approval. Invalid is
// not closed, since a clock that is behind recovers; it still permits nothing.
func (r *Request) Closed() bool {
	return r.Status == Denied || r.Status == Revoked || r.Status == Expired
}

// record is the stored part of a Request.
type record struct {
	ID        string           `json:"id"`
	Operation api.Operation    `json:"operation"`
	Digest    string           `json:"digest"`
	Rule      api.ApprovalRule `json:"rule"`
	Reason    string           `json:"reason"`
	Created   time.Time        `json:"created"`
}

type Approval struct {
	Approver     string    `json:"approver"`
	Registration string    `json:"registration"`
	Time         time.Time `json:"time"`
	Expires      time.Time `json:"expires"`
	Signature    []byte    `json:"signature"`
}

// Approver is a registered key. Registration is unique to each registration,
// so removing and re-adding a key does not revive its old approvals.
type Approver struct {
	Name         string            `json:"name"`
	Registration string            `json:"registration"`
	Key          ed25519.PublicKey `json:"key"`
}

type decision struct {
	By   string    `json:"by"`
	Time time.Time `json:"time"`
}

// signedBytes is the domain-separated message that an approver signs.
func signedBytes(id, opDigest string, rule api.ApprovalRule, a Approval) []byte {
	return []byte("stairgate approval v1\n" + api.Digest(struct {
		Request, Operation     string
		Rule                   api.ApprovalRule
		Approver, Registration string
		Time, Expires          time.Time
	}{id, opDigest, rule, a.Approver, a.Registration, a.Time.UTC(), a.Expires.UTC()}))
}

const (
	maxRecord = 64 << 10
	maxField  = 4096
	maxReason = 1000
	maxTTL    = 30 * 24 * time.Hour
)

var (
	idForm   = regexp.MustCompile(`^req-[0-9a-f]{20}$`)
	nameForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
)

type Store struct{ root *os.Root }

// Open creates the state directory if needed and makes it private to the user.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("approvals: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("approvals: %w", err)
	}
	s := &Store{root}
	for _, d := range []string{"approvers", "requests"} {
		if err := root.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("approvals: %w", err)
		}
	}
	for _, d := range []string{".", "approvers", "requests"} {
		st, err := root.Lstat(d)
		if err == nil && !st.IsDir() {
			err = fmt.Errorf("%s is not a directory", d)
		}
		if err == nil && st.Mode().Perm() != 0o700 {
			err = root.Chmod(d, 0o700)
		}
		if err != nil {
			return nil, fmt.Errorf("approvals: %w", err)
		}
	}
	if err := s.syncDir("."); err != nil {
		return nil, err
	}
	return s, nil
}

// AddApprover registers a key under a new name. A key can have one name only.
func (s *Store) AddApprover(name string, pub ed25519.PublicKey) error {
	if !nameForm.MatchString(name) {
		return errors.New("approvals: invalid approver name")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("approvals: invalid public key")
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	have, err := s.Approvers()
	if err != nil {
		return err
	}
	for _, a := range have {
		if strings.EqualFold(a.Name, name) {
			return fmt.Errorf("approvals: approver %s already exists", a.Name)
		}
		if a.Key.Equal(pub) {
			return fmt.Errorf("approvals: this key is already registered to %s", a.Name)
		}
	}
	return s.create("approvers/"+name+".json", Approver{name, api.NewID("reg-"), pub})
}

// RemoveApprover withdraws a key and so invalidates every approval it made.
func (s *Store) RemoveApprover(name string) error {
	if !nameForm.MatchString(name) {
		return errors.New("approvals: invalid approver name")
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.root.Remove("approvers/" + name + ".json"); err != nil {
		return fmt.Errorf("approvals: %w", err)
	}
	return s.syncDir("approvers")
}

func (s *Store) Approvers() ([]Approver, error) {
	names, err := s.names("approvers")
	if err != nil {
		return nil, err
	}
	var out []Approver
	for _, n := range names {
		a, err := s.approver(strings.TrimSuffix(n, ".json"))
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, nil
}

func (s *Store) approver(name string) (*Approver, error) {
	if !nameForm.MatchString(name) {
		return nil, errors.New("approvals: invalid approver name")
	}
	var a Approver
	if err := s.read("approvers/"+name+".json", &a); errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("approvals: %s is not a registered approver", name)
	} else if err != nil {
		return nil, err
	}
	if a.Name != name || a.Registration == "" || len(a.Key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("approvals: approver record %s is invalid", name)
	}
	return &a, nil
}

// Request records an operation for approval. While an identical operation is
// pending or approved, that request is returned instead of a new one.
func (s *Store) Request(op api.Operation, rule api.ApprovalRule, reason string) (*Request, error) {
	if err := checkOperation(op); err != nil {
		return nil, err
	}
	if err := checkRule(rule); err != nil {
		return nil, err
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	now := clean(time.Now())
	same, err := s.matching(op, now)
	if err != nil {
		return nil, err
	}
	for _, r := range same {
		if r.Status != Pending && r.Status != Approved {
			continue
		}
		if r.Rule != rule {
			return nil, fmt.Errorf("approvals: request %s for this operation has a different rule; deny it first", r.ID)
		}
		return r, nil
	}

	rec := record{api.NewID("req-"), op, api.Digest(op), rule, cleanReason(reason), now}
	// The directory appears under its real name only once it is complete.
	tmp := "requests/.tmp-" + rec.ID
	if err := s.root.Mkdir(tmp, 0o700); err != nil {
		return nil, fmt.Errorf("approvals: %w", err)
	}
	if err := s.create(tmp+"/request.json", rec); err != nil {
		return nil, err
	}
	if err := s.root.Rename(tmp, "requests/"+rec.ID); err != nil {
		return nil, fmt.Errorf("approvals: %w", err)
	}
	if err := s.syncDir("requests"); err != nil {
		return nil, err
	}
	return s.evaluate(rec.ID, now, false)
}

// Approve signs a pending request as a registered approver.
func (s *Store) Approve(id, approver string, key ed25519.PrivateKey, now time.Time) (*Request, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("approvals: invalid private key")
	}
	if y := now.UTC().Year(); y < 1970 || y > 9000 {
		return nil, errors.New("approvals: implausible approval time")
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	who, err := s.approver(approver)
	if err != nil {
		return nil, err
	}
	now = clean(now)
	// A concurrent approver may have read the clock slightly later than we did.
	r, err := s.evaluate(id, now, true)
	if err != nil {
		return nil, err
	}
	for _, a := range r.Approvals {
		if a.Approver == approver {
			return nil, fmt.Errorf("approvals: %s has already approved %s", approver, id)
		}
	}
	if r.Status != Pending {
		return nil, fmt.Errorf("approvals: request %s is %s, not pending", id, r.Status)
	}
	for _, a := range r.Approvals {
		if other, err := s.approver(a.Approver); err != nil {
			return nil, err
		} else if other.Key.Equal(who.Key) {
			return nil, fmt.Errorf("approvals: the key of %s has already approved %s", approver, id)
		}
	}
	a := Approval{Approver: approver, Registration: who.Registration, Time: now, Expires: now.Add(r.Rule.TTL)}
	msg := signedBytes(id, r.Digest, r.Rule, a)
	a.Signature = ed25519.Sign(key, msg)
	if !ed25519.Verify(who.Key, msg, a.Signature) {
		return nil, fmt.Errorf("approvals: the key is not the one registered for %s", approver)
	}
	if err := s.create("requests/"+id+"/approval-"+approver+".json", a); err != nil {
		return nil, err
	}
	return s.evaluate(id, now, true)
}

// Deny refuses a request for good, whatever its state.
func (s *Store) Deny(id, by string) error { return s.decide(id, by, "denied.json") }

// Revoke withdraws a request for good, whatever its state.
func (s *Store) Revoke(id, by string) error { return s.decide(id, by, "revoked.json") }

func (s *Store) decide(id, by, file string) error {
	if err := checkID(id); err != nil {
		return err
	}
	if by == "" || len(by) > 128 || !printable(by) {
		return errors.New("approvals: invalid name for who decided")
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := s.root.Lstat("requests/" + id); errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("approvals: %w", err)
	}
	err = s.create("requests/"+id+"/"+file, decision{by, clean(time.Now())})
	if errors.Is(err, fs.ErrExist) {
		return nil // already in force
	}
	return err
}

// Check returns the grant for exactly this operation, or an error if there is
// none in force at now.
func (s *Store) Check(op api.Operation, now time.Time) (*api.Grant, error) {
	if err := checkOperation(op); err != nil {
		return nil, err
	}
	same, err := s.matching(op, clean(now))
	if err != nil {
		return nil, err
	}
	var best *Request
	why := "nobody has requested it"
	for _, r := range same {
		if r.Status != Approved {
			why = "request " + r.ID + " is " + r.Status
			if r.Problem != "" {
				why += ": " + r.Problem
			}
		} else if best == nil || r.Expires.After(best.Expires) {
			best = r
		}
	}
	if best == nil {
		return nil, fmt.Errorf("%w: %s", ErrNotApproved, why)
	}
	return &api.Grant{ID: best.ID, Operation: best.Operation, Expires: best.Expires}, nil
}

// Get returns a request with its status at the current time.
func (s *Store) Get(id string) (*Request, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	return s.evaluate(id, clean(time.Now()), false)
}

// List returns every request, oldest first. One with unreadable records is
// listed as Invalid rather than hiding the others.
func (s *Store) List() ([]*Request, error) {
	now := clean(time.Now())
	ids, err := s.ids()
	if err != nil {
		return nil, err
	}
	out := make([]*Request, 0, len(ids))
	for _, id := range ids {
		r, err := s.evaluate(id, now, false)
		if err != nil {
			r = &Request{ID: id, Status: Invalid, Problem: err.Error()}
		}
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b *Request) int { return a.Created.Compare(b.Created) })
	return out, nil
}

func (s *Store) ids() ([]string, error) {
	names, err := s.names("requests")
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(names, func(n string) bool { return !idForm.MatchString(n) }), nil
}

// matching evaluates every request for op. Unreadable requests cannot grant
// anything and are skipped.
func (s *Store) matching(op api.Operation, now time.Time) ([]*Request, error) {
	ids, err := s.ids()
	if err != nil {
		return nil, err
	}
	var out []*Request
	for _, id := range ids {
		if r, err := s.evaluate(id, now, false); err == nil && r.Operation == op {
			out = append(out, r)
		}
	}
	return out, nil
}

// evaluate derives the state of a request from its files. Only Approved
// permits anything, and only this function sets it.
// With skew, a now before the latest approval is moved up to it; otherwise it
// makes the request Invalid.
func (s *Store) evaluate(id string, now time.Time, skew bool) (*Request, error) {
	dir := "requests/" + id
	var rec record
	if err := s.read(dir+"/request.json", &rec); errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	r := &Request{
		ID: id, Operation: rec.Operation, Digest: api.Digest(rec.Operation), Rule: rec.Rule,
		Reason: rec.Reason, Created: rec.Created, Status: Invalid, Approvals: []Approval{},
	}
	if rec.ID != id || rec.Digest != r.Digest || checkOperation(rec.Operation) != nil || checkRule(rec.Rule) != nil {
		r.Problem = "request record was altered"
		return r, nil
	}

	r.Problem = s.loadApprovals(dir, r)
	for _, d := range []struct{ file, status string }{{"denied.json", Denied}, {"revoked.json", Revoked}} {
		// Presence decides: a damaged record still cancels the request.
		if _, err := s.root.Lstat(dir + "/" + d.file); err == nil {
			r.Status, r.Problem = d.status, ""
			return r, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("approvals: %w", err)
		}
	}
	if r.Problem != "" {
		return r, nil
	}

	var latest time.Time
	for _, a := range r.Approvals {
		if a.Time.After(latest) {
			latest = a.Time
		}
	}
	if now.Before(latest) {
		if !skew {
			r.Problem = "the clock is before an approval time"
			return r, nil
		}
		now = latest
	}
	switch {
	case len(r.Approvals) > 0 && !now.Before(r.Expires):
		r.Status = Expired
	case len(r.Approvals) >= r.Rule.Tiers:
		r.Status = Approved
	default:
		r.Status = Pending
	}
	return r, nil
}

// loadApprovals fills r.Approvals and r.Expires with verified approvals and
// describes the first one that fails verification.
func (s *Store) loadApprovals(dir string, r *Request) string {
	names, err := s.names(dir)
	if err != nil {
		return "approvals cannot be read"
	}
	keys := map[string]bool{}
	for _, file := range names {
		rest, ok := strings.CutPrefix(file, "approval-")
		if !ok {
			continue
		}
		name := strings.TrimSuffix(rest, ".json")
		who, err := s.approver(name)
		if err != nil {
			return "an approver is no longer registered"
		}
		var a Approval
		if err := s.read(dir+"/"+file, &a); err != nil {
			return "an approval record is damaged"
		}
		switch {
		case a.Approver != name || a.Registration != who.Registration:
			return "an approval does not belong to the registered approver"
		case !a.Expires.Equal(a.Time.Add(r.Rule.TTL)):
			return "an approval has the wrong expiry"
		case !ed25519.Verify(who.Key, signedBytes(r.ID, r.Digest, r.Rule, a), a.Signature):
			return "an approval signature is invalid"
		case keys[string(who.Key)]:
			return "one key approved under two names"
		}
		keys[string(who.Key)] = true
		r.Approvals = append(r.Approvals, a)
		if r.Expires.IsZero() || a.Expires.Before(r.Expires) {
			r.Expires = a.Expires
		}
	}
	return ""
}

func checkID(id string) error {
	if !idForm.MatchString(id) {
		return errors.New("approvals: invalid request ID")
	}
	return nil
}

func checkRule(r api.ApprovalRule) error {
	if r.Tiers != 1 && r.Tiers != 2 {
		return errors.New("approvals: tiers must be 1 or 2")
	}
	if r.TTL <= 0 || r.TTL > maxTTL {
		return errors.New("approvals: ttl is out of range")
	}
	return nil
}

// checkOperation also refuses invalid UTF-8, because JSON encoding would give
// two different operations the same digest, and control or formatting
// characters, because an approver reads these fields on a terminal.
func checkOperation(op api.Operation) error {
	switch op.Op {
	case api.OpEgress, api.OpFile, api.OpCredential, api.OpBudget, api.OpApply:
	default:
		return errors.New("approvals: unknown operation")
	}
	if op.Target == "" {
		return errors.New("approvals: operation has no target")
	}
	for _, f := range []string{op.Target, op.Repository, op.Environment, op.Session, op.Agent, op.Policy, op.State} {
		if len(f) > maxField || !printable(f) {
			return errors.New("approvals: an operation field is too long or not printable")
		}
	}
	return nil
}

func printable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func cleanReason(s string) string {
	s = s[:min(len(s), maxReason)]
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s))
}

// clean makes a time survive a JSON round trip unchanged.
func clean(t time.Time) time.Time { return t.Round(0).UTC() }

// lock serialises writers across goroutines and processes. The kernel releases
// it if the holder dies.
func (s *Store) lock() (func(), error) {
	f, err := s.root.OpenFile("lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("approvals: %w", err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("approvals: lock: %w", err)
	}
	return func() { f.Close() }, nil
}

// create writes a new record. It becomes visible complete and synced, and
// fails with fs.ErrExist rather than replace an existing one.
func (s *Store) create(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("approvals: %w", err)
	}
	dir := path.Dir(name)
	tmp := dir + "/" + api.NewID(".tmp-")
	f, err := s.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("approvals: %w", err)
	}
	defer s.root.Remove(tmp)
	_, err = f.Write(append(b, '\n'))
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = s.root.Link(tmp, name)
	}
	if err != nil {
		return fmt.Errorf("approvals: %w", err)
	}
	return s.syncDir(dir)
}

func (s *Store) syncDir(dir string) error {
	d, err := s.root.Open(dir)
	if err == nil {
		err = errors.Join(d.Sync(), d.Close())
	}
	if err != nil {
		return fmt.Errorf("approvals: %w", err)
	}
	return nil
}

func (s *Store) read(name string, v any) error {
	// os.Root follows links that stay inside it, whatever the open flags say.
	link, err := s.root.Lstat(name)
	if err != nil {
		return fmt.Errorf("approvals: %w", err)
	}
	f, err := s.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("approvals: %w", err)
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !link.Mode().IsRegular() || !os.SameFile(link, st) {
		return fmt.Errorf("approvals: %s is not a regular file", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil {
		return fmt.Errorf("approvals: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if len(b) > maxRecord || dec.Decode(v) != nil {
		return fmt.Errorf("approvals: %s is damaged", name)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("approvals: %s is damaged", name)
	}
	return nil
}

// names lists a directory in order, without temporary files.
func (s *Store) names(dir string) ([]string, error) {
	entries, err := fs.ReadDir(s.root.FS(), dir)
	if err != nil {
		return nil, fmt.Errorf("approvals: %w", err)
	}
	var out []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out, nil
}
