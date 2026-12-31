package network

import (
	"math"
	"strconv"
	"strings"
	"time"

	"stairgate/internal/api"
)

// Limit names carried by MsgHold.
const (
	holdTokens   = "tokens"
	holdCost     = "cost_usd"
	holdBytes    = "network_bytes"
	holdRequests = "network_requests"
)

// holdLocked announces a limit once and keeps it closed until a grant reopens it.
func (g *gateway) holdLocked(name string) {
	if g.held[name] {
		return
	}
	g.held[name] = true
	g.postUsageLocked()
	g.box.post(api.Message{Type: api.MsgHold, Error: name})
}

func (g *gateway) postUsage() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.postUsageLocked()
}

func (g *gateway) postUsageLocked() {
	if g.usage != g.posted {
		g.posted = g.usage
		u := g.usage
		g.box.post(api.Message{Type: api.MsgUsage, Usage: &u})
	}
}

func (g *gateway) grant(gr api.Grant) error {
	now := time.Now()
	live := now.Before(gr.Expires)
	g.mu.Lock()
	defer g.mu.Unlock()
	switch gr.Operation.Op {
	case api.OpEgress:
		if live {
			g.dropGrantLocked(gr.ID)
			g.grants = append(g.grants, gr)
		}
	case api.OpBudget:
		b, ok := parseBudget(gr.Operation.Target)
		if !ok {
			return errMalformed
		}
		if _, dup := g.budgets[gr.ID]; dup || !live {
			return nil
		}
		g.budgets[gr.ID] = b
		g.extra.tokens += b.tokens
		g.extra.cost += b.cost
		if b.tokens > 0 {
			delete(g.held, holdTokens)
		} else {
			delete(g.held, holdCost)
		}
	}
	return nil // other operations are not the gateway's to enforce
}

func parseBudget(target string) (b budget, ok bool) {
	name, value, _ := strings.Cut(target, "=")
	var err error
	switch name {
	case "tokens":
		b.tokens, err = strconv.ParseInt(value, 10, 64)
		return b, err == nil && b.tokens > 0 && b.tokens < 1<<53
	case "cost_usd":
		b.cost, err = strconv.ParseFloat(value, 64)
		return b, err == nil && b.cost > 0 && !math.IsInf(b.cost, 0)
	}
	return b, false
}

func (g *gateway) dropGrantLocked(id string) {
	kept := g.grants[:0]
	for _, gr := range g.grants {
		if gr.ID != id {
			kept = append(kept, gr)
		}
	}
	g.grants = kept
}

func (g *gateway) revoke(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dropGrantLocked(id)
	g.cut(errRevoked, func(f *flow) bool { return f.grant == id })
	if b, ok := g.budgets[id]; ok {
		g.extra.tokens -= b.tokens
		g.extra.cost -= b.cost
		delete(g.budgets, id)
	}
}

// spend charges n bytes before they are passed on. The chunk that would cross
// the limit is not passed on and the flow is cut.
func (f *flow) spend(out bool, n int) error {
	g := f.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.usage.BytesOut+g.usage.BytesIn+int64(n) > g.policy.Limits.NetworkBytes {
		g.holdLocked(holdBytes)
		f.cancel(errBudget)
		return errBudget
	}
	if out {
		g.usage.BytesOut += int64(n)
		f.out.Add(int64(n))
	} else {
		g.usage.BytesIn += int64(n)
		f.in.Add(int64(n))
	}
	return nil
}

func (g *gateway) price(model string) (p api.Price, ok bool) {
	best := ""
	for prefix, v := range g.prices {
		if strings.HasPrefix(model, prefix) && (!ok || len(prefix) > len(best)) {
			best, p, ok = prefix, v, true
		}
	}
	// Fast variants cost more than the model whose prefix they share, and so do
	// OpenAI's "-pro" models. There only a date may follow a known name.
	rest := model[len(best):]
	if strings.HasSuffix(model, "-fast") && !strings.HasSuffix(best, "-fast") ||
		strings.HasPrefix(model, "gpt-") && rest != "" && !strings.HasPrefix(rest, "-20") {
		return api.Price{}, false
	}
	return p, ok
}

type tokens struct{ in, out, cacheRead, cacheWrite int64 }

func (t tokens) total() int64 { return t.in + t.out + t.cacheRead + t.cacheWrite }

// atLength returns the rates for a request with this much input.
func atLength(p api.Price, input int64) api.Price {
	if p.LongOver > 0 && input > p.LongOver {
		p.Input, p.CacheRead, p.CacheWrite = p.Input*p.LongInput, p.CacheRead*p.LongInput, p.CacheWrite*p.LongInput
		p.Output *= p.LongOutput
	}
	return p
}

func (t tokens) cost(p api.Price) float64 {
	p = atLength(p, t.in+t.cacheRead+t.cacheWrite)
	return (float64(t.in)*p.Input + float64(t.out)*p.Output +
		float64(t.cacheRead)*p.CacheRead + float64(t.cacheWrite)*p.CacheWrite) / 1e6
}

// reservation holds back the most a request may use until its real usage is known.
type reservation struct {
	g             *gateway
	model         string
	input, output int64
	cost          float64
	priced        bool
}

const (
	refusedUnpriced = "model_without_price"
	refusedBusy     = "budget_reserved" // may fit once requests in flight finish
)

// reserve admits a model request against the remaining budget, counting every
// request in flight at its maximum, priced at the dearest named model and its
// dearest input rate. models has the one that answers first in front.
//
// The price of a hard cap is that the end of a budget cannot be spent. Claude
// Code 2.1.355 opens with 50 kB and max_tokens 128000, which reserves about
// 178,000 tokens, or 3 USD on Opus 5.6, and typically uses a tenth of that.
// The reservation is returned when the response ends, so what matters is only
// that this much is left when a request starts: a 5 USD budget holds once some
// 2 USD are spent, and admits one such request at a time. As a conversation
// grows to 600 kB it needs 730,000 tokens left. A lower
// CLAUDE_CODE_MAX_OUTPUT_TOKENS reserves less.
func (g *gateway) reserve(models []string, input, output int64) (r *reservation, refused string) {
	r = &reservation{g: g, model: models[0], input: input, output: output, priced: true}
	for _, m := range models {
		p, ok := g.price(m)
		p = atLength(p, input)
		r.priced = r.priced && ok
		r.cost = max(r.cost, (float64(input)*max(p.Input, p.CacheWrite, p.CacheRead)+float64(output)*p.Output)/1e6)
	}
	need := input + output

	g.mu.Lock()
	defer g.mu.Unlock()
	if l := g.policy.Limits.MaxCostUSD; l >= 0 {
		if !r.priced {
			return nil, refusedUnpriced
		}
		if g.held[holdCost] || g.usage.EstimatedCostUSD+r.cost > l+g.extra.cost || g.usage.EstimatedCostUSD >= l+g.extra.cost {
			g.holdLocked(holdCost)
			return nil, holdCost
		}
	}
	if l := g.policy.Limits.MaxTokens; l >= 0 {
		if g.held[holdTokens] || g.usage.Tokens()+need > l+g.extra.tokens {
			g.holdLocked(holdTokens)
			return nil, holdTokens
		}
		if g.usage.Tokens()+g.reserved.tokens+need > l+g.extra.tokens {
			return nil, refusedBusy
		}
	}
	if l := g.policy.Limits.MaxCostUSD; l >= 0 && g.usage.EstimatedCostUSD+g.reserved.cost+r.cost > l+g.extra.cost {
		return nil, refusedBusy
	}
	g.reserved.tokens += need
	g.reserved.cost += r.cost
	g.usage.ModelRequests++
	return r, ""
}

// settle replaces the reservation with what was used. A nil usage means the
// final count never arrived, and charges the whole reservation: whatever the
// provider bills, abandoning a request saves nothing.
func (r *reservation) settle(used *usage) {
	g := r.g
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reserved.tokens -= r.input + r.output
	g.reserved.cost -= r.cost
	if g.reserved.tokens == 0 { // nothing in flight: discard rounding error
		g.reserved.cost = 0
	}
	if used == nil {
		g.usage.InputTokens += r.input
		g.usage.OutputTokens += r.output
		g.usage.EstimatedCostUSD += r.cost
		g.usage.CostKnown = g.usage.CostKnown && r.priced
	} else {
		g.chargeLocked(r.model, used.tokens)
		g.usage.CostKnown = g.usage.CostKnown && !used.modified
		for _, e := range used.extra {
			model := e.model
			if model == "" {
				model = r.model
			}
			g.chargeLocked(model, e.tokens)
		}
	}
	if l := g.policy.Limits.MaxTokens; l >= 0 && g.usage.Tokens() >= l+g.extra.tokens {
		g.holdLocked(holdTokens)
	}
	if l := g.policy.Limits.MaxCostUSD; l >= 0 && g.usage.EstimatedCostUSD >= l+g.extra.cost {
		g.holdLocked(holdCost)
	}
	g.postUsageLocked()
}

func (g *gateway) chargeLocked(model string, t tokens) {
	if t.total() == 0 {
		return
	}
	g.usage.InputTokens += t.in
	g.usage.OutputTokens += t.out
	g.usage.CacheReadTokens += t.cacheRead
	g.usage.CacheWriteTokens += t.cacheWrite
	p, ok := g.price(model)
	g.usage.CostKnown = g.usage.CostKnown && ok
	g.usage.EstimatedCostUSD += t.cost(p)
}
