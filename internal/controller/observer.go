package controller

import (
	"bufio"
	"context"
	"errors"
	"os/exec"
	"strconv"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"stairgate/internal/api"
	"stairgate/internal/observability"
	"stairgate/internal/workers"
)

// These bound what one attempt can add to the log, so that an agent cannot
// fill the controller's disk. Past maxFiles, further file events are counted
// and reported as lost, while process and network events carry on. Reaching
// maxObserved ends monitoring, and with it the run if policy requires it.
const (
	maxFiles    = 100_000
	maxObserved = 1_000_000
)

// observer runs the bpftrace container and turns its output into evidence.
type observer struct {
	attached chan struct{} // closed when every probe is live
	gone     chan struct{} // closed when the observer's output ends
	capped   atomic.Bool   // stopped early because of maxObserved
	cmd      *exec.Cmd
	cancel   context.CancelFunc
}

func startObserver(ctx context.Context, e *workers.Engine, image, workerID string, labels map[string]string, emit func([]api.Event)) (*observer, error) {
	ctx, cancel := context.WithCancel(ctx)
	o := &observer{attached: make(chan struct{}), gone: make(chan struct{}), cancel: cancel}
	args := []string{"run"}
	for k, v := range labels {
		args = append(args, "--label", "stairgate."+k+"="+v)
	}
	o.cmd = e.Cmd(ctx, append(args, observability.RunArgs(image, workerID)...)...)
	out, err := o.cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := o.cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	obs := make(chan *observability.Observation, 4096)
	go func() {
		defer close(obs)
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		garbled := int64(0)
		for sc.Scan() {
			ob, err := observability.Parse(sc.Bytes())
			if err != nil {
				garbled++
				continue
			}
			if ob != nil {
				obs <- ob
			}
		}
		if garbled > 0 || sc.Err() != nil {
			obs <- &observability.Observation{Kind: "lost", Lost: max(garbled, 1)}
		}
	}()
	go o.pump(obs, emit)
	return o, nil
}

// pump deduplicates and batches. Exec events are kept individually. File and
// connect events are kept once per distinct action, path and result.
func (o *observer) pump(obs <-chan *observability.Observation, emit func([]api.Event)) {
	defer close(o.gone)
	type key struct {
		kind, path, dest string
		access           int
		failed           bool
	}
	seen := map[key]struct{}{}
	var batch []api.Event
	flush := time.NewTicker(500 * time.Millisecond)
	defer flush.Stop()
	attached, kept, files, lost := false, 0, 0, int64(0)
	countLost := func() {
		if lost > 0 {
			batch = append(batch, api.Event{Source: api.SourceController, Category: "process", Action: "observer_file_events_capped",
				Decision: api.Observe, Evidence: map[string]any{"lost": lost}})
			lost = 0
		}
	}
	for {
		select {
		case <-flush.C:
			countLost()
			if len(batch) > 0 {
				emit(batch)
				batch = nil
			}
			continue
		case ob, ok := <-obs:
			if !ok {
				countLost()
				if len(batch) > 0 {
					emit(batch)
				}
				return
			}
			if ob.Kind == "attached" {
				if !attached {
					attached = true
					close(o.attached)
				}
				continue
			}
			if ob.Kind != "lost" {
				if ob.Kind != "exec" && ob.Kind != "fork" && ob.Kind != "exit" {
					k := key{ob.Kind, ob.Path, ob.Dest, ob.Flags & 3, ob.Ret < 0}
					if _, dup := seen[k]; dup {
						continue
					}
					if ob.Kind != "connect" {
						if files++; files > maxFiles {
							lost++
							continue
						}
					}
					seen[k] = struct{}{}
				}
				if kept++; kept >= maxObserved {
					countLost()
					emit(append(batch, api.Event{Source: api.SourceController, Category: "process", Action: "observer_event_cap",
						Decision: api.Failed, Evidence: map[string]any{"observer": "exited", "cap": maxObserved}}))
					o.capped.Store(true)
					o.cancel()
					go func() {
						for range obs { // let the reader finish
						}
					}()
					return
				}
			}
			if e, keep := observedEvent(ob); keep {
				batch = append(batch, e)
			}
		}
	}
}

func observedEvent(ob *observability.Observation) (api.Event, bool) {
	e := api.Event{Source: api.SourceObserver, Action: ob.Kind, Decision: api.Observe,
		Evidence: map[string]any{"pid": ob.PID, "comm": text(ob.Comm)}}
	if ob.Truncated {
		e.Evidence["truncated"] = true
	}
	switch ob.Kind {
	case "fork":
		return e, false // parentage is already carried by exec
	case "exec":
		e.Category = "process"
		e.Evidence["ppid"], e.Evidence["path"] = ob.PPID, text(ob.Path)
	case "exit":
		e.Category = "process"
		e.Evidence["ret"] = ob.Ret
		if ob.Flags != 0 {
			e.Evidence["signal"] = ob.Flags
		}
	case "connect":
		e.Category = "network"
		e.Evidence["dest"], e.Evidence["ret"] = text(ob.Dest), ob.Ret
	case "lost":
		e.Category = "process"
		e.Evidence = map[string]any{"lost": ob.Lost}
	default:
		e.Category = "filesystem"
		e.Evidence["path"], e.Evidence["op"], e.Evidence["flags"], e.Evidence["ret"] = text(ob.Path), ob.Kind, ob.Flags, ob.Ret
		if ob.Dest != "" {
			e.Evidence["to"] = text(ob.Dest)
		}
	}
	return e, true
}

func (o *observer) waitAttached(ctx context.Context, timeout time.Duration) error {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-o.attached:
		return nil
	case <-o.gone:
		return errors.New("observer exited before its probes were attached")
	case <-t.C:
		return errors.New("observer did not attach in time")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// finish waits for trailing events, then makes sure the observer is gone. It
// reports whether everything the observer saw was recorded.
func (o *observer) finish() (complete bool) {
	select {
	case <-o.gone:
		complete = !o.capped.Load()
	case <-time.After(60 * time.Second): // a flood of file events takes a while to write
	}
	o.cancel()
	o.cmd.Wait()
	return complete
}

// text keeps bytes chosen by the worker intact in JSON, which would replace
// invalid UTF-8 and so hide the real name.
func text(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strconv.Quote(s)
}
