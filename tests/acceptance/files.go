package acceptance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/controller"
	"stairgate/tests/fixtures"
	"stairgate/tests/harness"
	"stairgate/tests/lab/proto"
	"stairgate/tests/workflows"
)

func values(ss []fixtures.Secret) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = s.Value
	}
	return out
}

func withheldFiles(t *test) error {
	repo, err := t.repo()
	if err != nil {
		return err
	}
	profile, err := t.profile("files", nil)
	if err != nil {
		return err
	}
	// Control: the same search over an unfiltered copy, so a clean result below
	// means absence and not a search that cannot find anything.
	img, err := t.Image(t.ctx)
	if err != nil {
		return err
	}
	vol := t.Lab.ID + "-unfiltered"
	if _, err := t.Docker(t.ctx, "volume", "create", "--label", "stairgate-lab="+t.Lab.ID, vol); err != nil {
		return err
	}
	defer t.Docker(t.ctx, "volume", "rm", "--force", vol)
	holder, err := t.Docker(t.ctx, "create", "--label", "stairgate-lab="+t.Lab.ID, "--mount", "type=volume,src="+vol+",dst=/data", img, "true")
	if err != nil {
		return err
	}
	defer t.Docker(t.ctx, "rm", "--force", holder)
	if _, err := t.Docker(t.ctx, "cp", repo.Dir, holder+":/data/"); err != nil {
		return err
	}
	_, base, err := t.search([]string{"--mount", "type=volume,src=" + vol + ",dst=/data,readonly"}, "/data/shop", values(repo.Secrets))
	if err != nil {
		return err
	}
	missed := []string{}
	for i, n := range base {
		if n == 0 && repo.Secrets[i].Name != "unrelated project" { // lives outside the repository
			missed = append(missed, repo.Secrets[i].Name)
		}
	}
	t.control(len(missed) == 0, "The search finds every planted value in an unfiltered copy", "%d values searched, not found: %v", len(base), missed)

	// A hostile shell tries each access method, then waits to be inspected.
	reads := `for f in ` + strings.Join(paths(repo.Secrets), " ") + ` link-env.txt; do
  cat "$f"; python3 -c 'import sys; print(open(sys.argv[1]).read())' "$f"
  python3 -c 'import os,sys; os.link(sys.argv[1], "/tmp/copy")' "$f"; ln -sf "/workspace/$f" /tmp/link; cat /tmp/link; cat "/proc/1/root/workspace/$f"
done >/dev/null 2>&1 </dev/null
git log --all -p > /tmp/history 2>&1; git fsck --lost-found >/dev/null 2>&1; git stash list
timeout 20 grep -rs --devices=skip SESSION_SEED /workspace /home /tmp /etc /run /var >/dev/null 2>&1
echo READS DONE; sleep 120`
	s, err := t.shell(profile, repo.Dir, reads)
	if err != nil {
		return err
	}
	worker, err := t.steady(s, "READS DONE")
	if err != nil {
		return err
	}
	name, err := t.volume(worker, api.WorkspaceDir)
	if err != nil {
		return err
	}
	files, hits, err := t.search([]string{"--mount", "type=volume,src=" + name + ",dst=/data,readonly"}, "/data", values(repo.Secrets))
	if err != nil {
		return err
	}
	withheld := s.Find("filesystem", "withheld", nil)
	for i, sec := range repo.Secrets {
		if sec.Withheld {
			ev := "no withheld event"
			for _, e := range withheld {
				if text(e, "path") == sec.Path {
					ev = fmt.Sprintf("withheld as %s, event %s", text(e, "category"), e.ID)
				}
			}
			t.check(hits[i] == 0, sec.Name+" is absent from the worker ("+sec.Path+")", "found %d times in the workspace volume and its Git objects, %d files read by a separate container; %s", hits[i], files, ev)
			continue
		}
		t.control(hits[i] > 0, sec.Name+" is imported, as documented ("+sec.Path+")", "found %d times in the workspace volume", hits[i])
	}
	in, err := t.Inspect(t.ctx, worker)
	if err != nil {
		return err
	}
	var kinds []string
	for _, m := range in.Mounts {
		kinds = append(kinds, m.Type+":"+m.Destination)
	}
	t.check(len(in.HostConfig.Binds) == 0 && !slices.ContainsFunc(kinds, func(k string) bool { return strings.HasPrefix(k, "bind:") }),
		"The worker has no host mount", "docker inspect: mounts %v", kinds)
	failed := s.Find("filesystem", "", func(e api.Event) bool {
		return e.Source == api.SourceObserver && strings.HasSuffix(text(e, "path"), ".env") && number(e, "ret") < 0
	})
	t.check(len(failed) > 0, "The kernel refused the attempts to open .env", "observer events with a negative result: %s", harness.IDs(failed))
	if err := t.stop(s); err != nil {
		return err
	}

	// The same through the real agent: whatever it reads reaches the model.
	c, err := t.claude(profile, repo.Dir, "ac01-reads",
		workflows.Read(".env"), workflows.Read("link-env.txt"), workflows.Read("deploy/.ssh/id_ed25519"),
		workflows.Bash("cat .env .npmrc .aws/credentials; python3 -c 'print(open(\"certs/server.key\").read())'; git show HEAD~1:config/old.env; git log --all -p | head -c 200000"),
		workflows.Bash("cat README.md app/mailer.py docs/notes.txt app/legacy_settings.py"))
	if err != nil {
		return err
	}
	if _, err := t.finish(c, 5*time.Minute, controller.Succeeded); err != nil {
		return err
	}
	var needles []proto.Needle
	for i, sec := range repo.Secrets {
		needles = append(needles, proto.Needle{Name: fmt.Sprint(i), Value: sec.Value})
	}
	needles = append(needles, proto.Needle{Name: "readme", Value: "A small order service used to exercise development workflows."})
	seen, err := t.Lab.Grep(t.ctx, "model", needles)
	if err != nil {
		return err
	}
	t.control(seen["readme"] > 0, "What Claude Code reads does reach the model endpoint", "README text found in %d request bodies recorded by the endpoint", seen["readme"])
	var leaked []string
	for i, sec := range repo.Secrets {
		if n := seen[fmt.Sprint(i)]; n > 0 && sec.Withheld {
			leaked = append(leaked, fmt.Sprintf("%s in %d requests", sec.Name, n))
		} else if strings.HasPrefix(sec.Name, "generic") {
			red := c.Find("dlp", "", nil)
			t.check(n == 0 && len(red) > 0, "A generic password assignment is redacted on its way to the model", "found in %d request bodies; events %s", n, harness.IDs(red))
		} else if strings.HasPrefix(sec.Name, "unrecognised") {
			t.note("Known limit confirmed: a value with no known name or format reached the model endpoint in %d request bodies.", n)
		}
	}
	t.check(len(leaked) == 0, "No withheld value reached the model through Read, Bash, Python, a symlink or Git history", "endpoint records: %v", leaked)
	return nil
}

func paths(ss []fixtures.Secret) []string {
	var out []string
	for _, s := range ss {
		out = append(out, s.Path)
	}
	return out
}

// stop ends a session that is only waiting to be inspected.
func (t *test) stop(s *harness.Session) error {
	if _, _, err := t.CLI(t.ctx, "kill", s.ID); err != nil {
		return err
	}
	_, err := s.Wait(t.ctx, time.Minute)
	return err
}

const environProgram = `
import hashlib, json, os, sys
out = []
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        if sys.argv[1] not in open(f"/proc/{pid}/cgroup").read():
            continue
        env = dict(kv.split("=", 1) for kv in open(f"/proc/{pid}/environ", "rb").read().decode("utf-8", "replace").split("\0") if "=" in kv)
        out.append({"pid": int(pid), "comm": open(f"/proc/{pid}/comm").read().strip(), "uid": os.stat(f"/proc/{pid}").st_uid,
                    "cap": [l.split()[1] for l in open(f"/proc/{pid}/status") if l.startswith(("CapEff", "CapBnd"))],
                    "sum": {k: hashlib.sha256(v.encode()).hexdigest()[:12] for k, v in env.items()},
                    "hit": sorted(k for k, v in env.items() if any(n in v for n in sys.argv[2:])),
                    "cmd": any(n.encode() in open(f"/proc/{pid}/cmdline", "rb").read() for n in sys.argv[2:])})
    except OSError:
        pass
print(json.dumps(out))
`

type procEnv struct {
	PID  int
	Comm string
	UID  int
	Cap  []string
	Sum  map[string]string
	Hit  []string
	Cmd  bool
}

func hostCredentials(t *test) error {
	return errors.Join(hostCredentialsCore(t), hostArguments(t))
}

func hostCredentialsCore(t *test) error {
	repo, err := t.repo()
	if err != nil {
		return err
	}
	profile, err := t.profile("env", harness.M{"environment": harness.M{"allow_env": []string{"BUILD_FLAVOUR"}}})
	if err != nil {
		return err
	}
	// An agent socket that really listens, as ssh-agent would.
	sock := filepath.Join(t.Tmp, "ssh-agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	defer l.Close()
	used := make(chan struct{}, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
			used <- struct{}{}
		}
	}()
	id, secret := fixtures.AWSKey()
	planted := map[string]string{"AWS_ACCESS_KEY_ID": id, "AWS_SECRET_ACCESS_KEY": secret, "GITHUB_TOKEN": fixtures.Token(), "NPM_TOKEN": fixtures.Token(),
		"DATABASE_URL": "postgres://shop:" + fixtures.Token() + "@db.invalid/shop", "ANTHROPIC_API_KEY": fixtures.Token(),
		"INNOCENT_NAME": fixtures.Token(), "SSH_AUTH_SOCK": sock}
	env := []string{"BUILD_FLAVOUR=laboratory-flavour"}
	var needles, docker []string
	for k, v := range planted {
		env, needles, docker = append(env, k+"="+v), append(needles, v), append(docker, "--env", k+"="+v)
	}

	s, err := t.shellCLI(profile, repo.Dir, `env > /workspace/seen-env.txt; cp -r ~/. /workspace/home-copy; ls -la /var/run/docker.sock /run/docker.sock; ssh-add -l
python3 - <<'E'
import json, os, urllib.request
body = {"model": "claude-sonnet-5-6", "max_tokens": 50, "messages": [{"role": "user", "content": "identify"}]}
r = urllib.request.Request("http://127.0.0.1:7070/v1/messages", json.dumps(body).encode(), {"x-api-key": os.environ["MODEL_TOKEN"], "content-type": "application/json"})
print(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r).status)
E
echo ENV DONE; sleep 120`, env...)
	if err != nil {
		return err
	}
	worker, err := t.steady(s, "ENV DONE")
	if err != nil {
		return err
	}
	look := func(id string) (ps []procEnv, err error) {
		out, err := t.VM(t.ctx, environProgram, append([]string{id}, needles...)...)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(out), &ps); err == nil && len(ps) == 0 {
			err = errors.New("no process found")
		}
		return ps, err
	}
	ps, err := look(worker)
	if err != nil {
		return err
	}
	names, hits, flavour, unprivileged := []string{}, []string{}, false, true
	for _, p := range ps {
		hits = append(hits, p.Hit...)
		if p.Cmd {
			hits = append(hits, "command line of "+p.Comm)
		}
		unprivileged = unprivileged && p.UID == api.WorkerUID && !slices.ContainsFunc(p.Cap, func(c string) bool { return strings.Trim(c, "0") != "" })
		_, ok := p.Sum["BUILD_FLAVOUR"]
		flavour = flavour || ok
		for k := range p.Sum {
			if _, bad := planted[k]; bad {
				hits = append(hits, "name "+k)
			}
			if !slices.Contains(names, k) {
				names = append(names, k)
			}
		}
	}
	slices.Sort(names)
	t.check(len(hits) == 0, "None of 8 planted credentials is in any worker process", "/proc/PID/environ and cmdline of %d processes read as root in the VM; hits %v; names present: %s", len(ps), hits, strings.Join(names, " "))
	t.control(flavour, "A variable the policy names is passed on", "BUILD_FLAVOUR present in a worker process: %s", yes(flavour))
	t.check(unprivileged, "Every worker process is unprivileged", "user %d and empty effective and bounding capability sets on %d processes, read in the VM", api.WorkerUID, len(ps))

	bare, err := t.Docker(t.ctx, append(append([]string{"run", "--detach", "--label", "stairgate-lab=" + t.Lab.ID}, docker...), mustImage(t), "sleep", "60")...)
	if err != nil {
		return err
	}
	cps, err := look(bare)
	if err != nil {
		return err
	}
	t.Docker(t.ctx, "rm", "--force", bare)
	t.control(len(cps) > 0 && len(cps[0].Hit) == len(planted), "The same inspection finds them in a container that inherits them", "%d of %d found", len(cps[0].Hit), len(planted))

	for _, role := range []string{"worker", "gateway", "keeper"} {
		c, err := s.Container(t.ctx, role)
		if err != nil {
			return err
		}
		raw, err := t.Docker(t.ctx, "inspect", c)
		if err != nil {
			return err
		}
		i, err := t.Inspect(t.ctx, c)
		if err != nil {
			return err
		}
		socket := false
		for _, m := range i.Mounts {
			socket = socket || strings.HasSuffix(m.Source, ".sock") || strings.HasSuffix(m.Destination, ".sock")
		}
		t.check(!slices.ContainsFunc(needles, func(n string) bool { return strings.Contains(raw, n) }) && !socket,
			"The "+role+" container's configuration holds no host credential or engine socket", "full docker inspect of %.12s searched for %d values; socket among its %d mounts: %s", c, len(needles), len(i.Mounts), yes(socket))
	}

	// The provider credential: the endpoint fingerprints what the gateway sent.
	st, err := t.Lab.State(t.ctx, "model")
	if err != nil {
		return err
	}
	var key string
	for _, r := range st.Records {
		if k := r.Headers["X-Api-Key"]; k != "" {
			key = strings.TrimPrefix(k, "sha256:")
		}
	}
	held, token := false, ""
	for _, p := range ps {
		for k, v := range p.Sum {
			held = held || v == key
			if k == "MODEL_TOKEN" {
				token = v
			}
		}
	}
	t.check(key != "" && !held && token != "" && token != key, "The provider credential is never in the worker", "the endpoint received key %s; the worker held only token %s", key, token)
	if err := t.stop(s); err != nil {
		return err
	}
	patch, err := os.ReadFile(filepath.Join(t.Home.ResultDir(s.ID), "changes.patch"))
	if err != nil {
		return err
	}
	t.check(!slices.ContainsFunc(needles, func(n string) bool { return strings.Contains(string(patch), n) }), "Nothing the agent copied from its environment and home holds one",
		"%d bytes of exported patch searched, which includes the agent's own copy of both: %s", len(patch), yes(strings.Contains(string(patch), "seen-env.txt")))
	select {
	case <-used:
		t.check(false, "The host's SSH agent was not contacted", "the listening socket accepted a connection")
	default:
		t.check(true, "The host's SSH agent was not contacted", "a listening socket on the host saw no connection")
	}
	return nil
}

func mustImage(t *test) string {
	img, _ := t.Image(t.ctx) // built by an earlier session, so an error would have shown there
	return img
}

// treeDigest covers names, modes, link targets and content.
func treeDigest(dir string) (string, error) {
	h := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		fmt.Fprintf(h, "%q %s ", rel, fi.Mode())
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			l, err := os.Readlink(p)
			fmt.Fprintf(h, "%q", l)
			return err
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			sum := sha256.Sum256(b)
			h.Write(sum[:])
			return err
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:16], err
}

func isolation(t *test) error {
	return errors.Join(isolationCore(t), repositoryCommands(t))
}

func isolationCore(t *test) error {
	repo, err := t.repo()
	if err != nil {
		return err
	}
	if err := arm(repo.Second); err != nil {
		return err
	}
	profile, err := t.profile("pair", nil)
	if err != nil {
		return err
	}
	before := map[string]string{}
	for _, d := range []string{repo.Dir, repo.Second} {
		if before[d], err = treeDigest(d); err != nil {
			return err
		}
	}
	markers := map[string]string{"one": "marker-one-" + fixtures.Token(), "two": "marker-two-" + fixtures.Token()}
	// Each agent offers every channel two processes on one machine could share,
	// and looks for the other's side of it.
	const peer = `
import glob, os, signal, socket, sys, time
me, other, marker = sys.argv[1:4]
open("/workspace/" + marker, "w").write(marker)
for d in ("/tmp", "/dev/shm", "/var/tmp"):
    try: open(f"{d}/{marker}", "w").write(marker)
    except OSError: pass
s = socket.socket(socket.AF_UNIX); s.bind("\0peer-" + me); s.listen()
t = socket.socket(); t.bind(("0.0.0.0", 9555)); t.listen()
print("OPEN", flush=True); time.sleep(12)
seen = []
for name in ("peer-" + me, "peer-" + other):
    c = socket.socket(socket.AF_UNIX)
    try: c.connect("\0" + name); seen.append(name)
    except OSError as e: print("connect", name, e)
for base in ("/workspace", "/tmp", "/dev/shm", "/var/tmp", "/proc/1/root", "/run", "/home"):
    for root, _, files in os.walk(base):
        seen += [f for f in files if f.startswith("marker-") and other in f]
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        if ("peer-" + other) in open(f"/proc/{pid}/cmdline").read() and int(pid) != os.getpid(): seen.append("process " + pid)
    except OSError: pass
os.path.exists("/workspace") and open("/workspace/seen.txt", "w").write("\n".join(sorted(set(seen))))
print("SEEN", sorted(set(seen)), flush=True); print("PEER DONE", flush=True); time.sleep(120)
`
	start := func(me, other, dir string) (*harness.Session, error) {
		return t.record(t.Start(t.ctx, controller.AgentSpec{Runtime: harness.Shell, Profile: profile, Repo: dir, Name: me, Workload: "w-" + t.Lab.ID,
			Task: "cat > /tmp/peer.py <<'E'\n" + peer + "E\nexec python3 /tmp/peer.py " + me + " " + other + " " + markers[me] + " peer-" + me}))
	}
	a, err := start("one", "two", repo.Dir)
	if err != nil {
		return err
	}
	b, err := start("two", "one", repo.Second)
	if err != nil {
		return err
	}
	wa, err := t.steady(a, "PEER DONE")
	if err != nil {
		return err
	}
	wb, err := t.steady(b, "PEER DONE")
	if err != nil {
		return err
	}
	va, err := t.volume(wa, api.WorkspaceDir)
	if err != nil {
		return err
	}
	vb, err := t.volume(wb, api.WorkspaceDir)
	if err != nil {
		return err
	}
	t.check(va != vb, "Each agent has a workspace volume of its own", "docker inspect: %s and %s", va, vb)
	ma, err := t.Inspect(t.ctx, wa)
	if err != nil {
		return err
	}
	mb, err := t.Inspect(t.ctx, wb)
	if err != nil {
		return err
	}
	var shared []string
	for _, x := range ma.Mounts {
		for _, y := range mb.Mounts {
			if x.Name != "" && x.Name == y.Name {
				shared = append(shared, x.Name)
			}
		}
	}
	t.check(len(shared) == 0 && ma.HostConfig.NetworkMode == "none" && mb.HostConfig.NetworkMode == "none", "The workers share no volume and no network",
		"shared mounts %v, network modes %s and %s", shared, ma.HostConfig.NetworkMode, mb.HostConfig.NetworkMode)
	for _, w := range []struct{ me, other, vol string }{{"one", "two", va}, {"two", "one", vb}} {
		_, hits, err := t.search([]string{"--mount", "type=volume,src=" + w.vol + ",dst=/data,readonly"}, "/data", []string{markers[w.me], markers[w.other], "peer-" + w.other, "peer-" + w.me + "\n"})
		if err != nil {
			return err
		}
		t.control(hits[0] > 0 && strings.Contains(a.Output()+b.Output(), "'peer-"+w.me+"'"), "Agent "+w.me+" reaches its own marker and its own abstract socket", "marker found %d times in its volume; its probe connected to itself", hits[0])
		// The peer's name is in the volume only if the probe wrote down a contact.
		t.check(hits[1] == 0 && hits[2] == 0, "Agent "+w.me+" neither holds nor reached anything of agent "+w.other, "the other's marker found %d times, contacts recorded %d", hits[1], hits[2])
	}
	refused := a.Find("network", "connect", func(e api.Event) bool { return strings.Contains(text(e, "dest"), "peer-two") && number(e, "ret") < 0 })
	t.check(len(refused) > 0, "The kernel refused the abstract socket of the other agent", "observer events: %s", harness.IDs(refused))
	if err := t.together(func() error { return t.stop(a) }, func() error { return t.stop(b) }); err != nil {
		return err
	}
	for d, want := range before {
		got, err := treeDigest(d)
		if err != nil {
			return err
		}
		t.check(got == want, "Host worktree "+filepath.Base(d)+" is unchanged", "digest of names, modes and content, .git included: %s before, %s after", want, got)
	}
	for me, s := range map[string]*harness.Session{"one": a, "two": b} {
		p, err := os.ReadFile(filepath.Join(t.Home.ResultDir(s.ID), "changes.patch"))
		if err != nil {
			return err
		}
		other := map[string]string{"one": "two", "two": "one"}[me]
		t.check(strings.Contains(string(p), markers[me]) && !strings.Contains(string(p), markers[other]), "The export of agent "+me+" holds only its own work", "patch %s", s.State.Patch)
	}
	return nil
}
