package network

import (
	"bytes"
	"encoding/json"
)

// usage is what one response consumed. extra holds sub-inferences the provider
// bills separately from the top-level totals.
type usage struct {
	tokens
	extra    []extraUsage
	modified bool // served at a rate the price table does not have
}

type extraUsage struct {
	model string
	tokens
}

type wireUsage struct {
	Input      *int64 `json:"input_tokens"`
	Output     *int64 `json:"output_tokens"`
	CacheRead  *int64 `json:"cache_read_input_tokens"`
	CacheWrite *int64 `json:"cache_creation_input_tokens"`
	Speed      string `json:"speed"`
	Geo        string `json:"inference_geo"`
	Iterations []struct {
		Type  string `json:"type"`
		Model string `json:"model"`
		wireTokens
	} `json:"iterations"`
}

type wireTokens struct {
	Input      int64 `json:"input_tokens"`
	Output     int64 `json:"output_tokens"`
	CacheRead  int64 `json:"cache_read_input_tokens"`
	CacheWrite int64 `json:"cache_creation_input_tokens"`
}

// merge applies one report. Reports are cumulative, so values only grow.
func (u *usage) merge(w *wireUsage) {
	grow := func(dst *int64, v *int64) {
		if v != nil && *v < 1<<53 {
			*dst = max(*dst, *v)
		}
	}
	grow(&u.in, w.Input)
	grow(&u.out, w.Output)
	grow(&u.cacheRead, w.CacheRead)
	grow(&u.cacheWrite, w.CacheWrite)
	u.modified = u.modified || w.Speed == "fast" || w.Geo == "us"
	if w.Iterations == nil {
		return
	}
	u.extra = u.extra[:0]
	for _, it := range w.Iterations {
		if it.Type == "message" { // already in the totals
			continue
		}
		var e extraUsage
		e.model = it.Model
		grow(&e.in, &it.Input)
		grow(&e.out, &it.Output)
		grow(&e.cacheRead, &it.CacheRead)
		grow(&e.cacheWrite, &it.CacheWrite)
		u.extra = append(u.extra, e)
	}
}

const maxSSELine = 4 << 20

// sseMeter reads usage out of a stream of server-sent events as it passes.
type sseMeter struct {
	openai         bool
	usage          usage
	started, final bool // message_start and the last message_delta were seen
	stopped        bool
	bytes          int64
	line           []byte
	skipping       bool // the current line is too long to be a usage report
}

func (m *sseMeter) feed(p []byte) {
	m.bytes += int64(len(p))
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		part := p
		if i >= 0 {
			part = p[:i]
		}
		if m.skipping = m.skipping || len(m.line)+len(part) > maxSSELine; !m.skipping {
			if i >= 0 && len(m.line) == 0 {
				m.event(part)
			} else {
				m.line = append(m.line, part...)
				if i >= 0 {
					m.event(m.line)
				}
			}
		}
		if i < 0 {
			return
		}
		m.line, m.skipping = m.line[:0], false
		p = p[i+1:]
	}
}

func (m *sseMeter) event(line []byte) {
	data, ok := bytes.CutPrefix(line, []byte("data:"))
	if ok && m.openai {
		m.responsesEvent(data)
		return
	}
	if !ok || !bytes.Contains(data, []byte(`"usage"`)) && !bytes.Contains(data, []byte(`"message_stop"`)) {
		return
	}
	var e struct {
		Type    string     `json:"type"`
		Usage   *wireUsage `json:"usage"`
		Message struct {
			Usage *wireUsage `json:"usage"`
		} `json:"message"`
	}
	if json.Unmarshal(data, &e) != nil {
		return
	}
	switch {
	case e.Type == "message_start" && e.Message.Usage != nil && e.Message.Usage.Input != nil:
		m.started = true
		m.usage.merge(e.Message.Usage)
	case e.Type == "message_delta" && e.Usage != nil && e.Usage.Output != nil:
		m.final = true
		m.usage.merge(e.Usage)
	case e.Type == "message_stop":
		m.stopped = true
	}
}

func parseUsage(body []byte) (u usage, ok bool) {
	var r struct {
		Usage *wireUsage `json:"usage"`
	}
	if json.Unmarshal(body, &r) != nil || r.Usage == nil || r.Usage.Input == nil || r.Usage.Output == nil {
		return u, false
	}
	u.merge(r.Usage)
	return u, true
}
