package dlp

import (
	"bytes"
	"cmp"
	"encoding/json/jsontext"
	"errors"
	"io"
	"slices"
)

// ScanJSON scans the decoded form of every string in data, so escaping hides
// nothing, and redacts inside strings only: Data is still valid JSON.
func (s *Scanner) ScanJSON(surface string, data []byte) (Result, error) {
	return s.scanJSON(surface, data, modeScan, false)
}

// ScanModelJSON is ScanJSON for model requests. Provider-signed fields
// (signature, redacted_thinking data, encrypted_*) and base64 sources break if
// altered, so a finding there at redact or above blocks the request. Tests that
// random base64 would trip, entropy and assignments, are not applied to them.
func (s *Scanner) ScanModelJSON(surface string, data []byte) (Result, error) {
	return s.scanJSON(surface, data, modeScan, true)
}

var errJSON = errors.New("dlp: invalid JSON")

func (s *Scanner) scanJSON(surface string, data []byte, m mode, opaque bool) (Result, error) {
	w := walker{
		s: s, m: m, opaque: opaque, surface: surface, data: data,
		// A bytes.Buffer is decoded in place, without a copy.
		dec: jsontext.NewDecoder(bytes.NewBuffer(data), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)),
	}
	w.res.Data = data
	for {
		err := w.value(nil)
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, errJSON
		}
	}
	// Opaque members are handled when their object closes, out of order.
	slices.SortFunc(w.edits, func(a, b edit) int { return cmp.Compare(a.start, b.start) })
	w.res.Data = applyEdits(data, w.edits)
	return w.res, nil
}

type walker struct {
	s       *Scanner
	m       mode
	opaque  bool
	surface string
	data    []byte
	dec     *jsontext.Decoder
	res     Result
	edits   []edit
}

type member struct {
	key, raw []byte
	start    int
}

func (w *walker) value(key []byte) error {
	switch w.dec.PeekKind() {
	case '{':
		return w.object()
	case '[':
		if _, err := w.dec.ReadToken(); err != nil {
			return err
		}
		for w.dec.PeekKind() != ']' {
			if err := w.value(key); err != nil {
				return noEOF(err)
			}
		}
		_, err := w.dec.ReadToken()
		return noEOF(err)
	}
	raw, start, err := w.read()
	if err != nil {
		return err
	}
	w.scalar(raw, key, start, w.m)
	return nil
}

// read returns the next value as a slice of the input, which outlives the
// decoder's own buffer guarantees.
func (w *walker) read() (raw []byte, start int, err error) {
	v, err := w.dec.ReadValue()
	if err != nil {
		return nil, 0, err
	}
	end := int(w.dec.InputOffset())
	return w.data[end-len(v) : end], end - len(v), nil
}

func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (w *walker) object() error {
	if _, err := w.dec.ReadToken(); err != nil {
		return err
	}
	var typ []byte
	var held []member // meaning depends on "type", which may come later
	for w.dec.PeekKind() != '}' {
		raw, start, err := w.read()
		if err != nil {
			return noEOF(err)
		}
		key := unquote(raw)
		w.scalar(raw, nil, start, w.m)
		if w.dec.PeekKind() == '"' {
			switch {
			case string(key) == "type":
				v, at, err := w.read()
				if err != nil {
					return noEOF(err)
				}
				typ = unquote(v)
				w.scalar(v, nil, at, w.m)
				continue
			case string(key) == "signature", string(key) == "data", bytes.HasPrefix(key, []byte("encrypted_")):
				v, at, err := w.read()
				if err != nil {
					return noEOF(err)
				}
				held = append(held, member{key, v, at})
				continue
			}
		}
		if err := w.value(key); err != nil {
			return noEOF(err)
		}
	}
	if _, err := w.dec.ReadToken(); err != nil {
		return noEOF(err)
	}
	for _, h := range held {
		m := w.m
		if w.opaque && isOpaque(string(typ), h) {
			m = modeOpaque
		}
		w.scalar(h.raw, h.key, h.start, m)
	}
	return nil
}

// isOpaque requires base64 content as well as the right place, so that plain
// text gains nothing from being put in such a field.
func isOpaque(typ string, h member) bool {
	switch key := string(h.key); {
	case key == "signature" && typ != "thinking",
		key == "data" && typ != "redacted_thinking" && typ != "base64":
		return false
	}
	v := h.raw[1 : len(h.raw)-1]
	return b64any.run(v, 0) == len(v)
}

func unquote(raw []byte) []byte {
	if bytes.IndexByte(raw, '\\') < 0 {
		return raw[1 : len(raw)-1]
	}
	v, _ := jsontext.AppendUnquote(nil, raw) // replaces invalid sequences and still returns the text
	return v
}

func (w *walker) scalar(raw, key []byte, start int, m mode) {
	if raw[0] != '"' {
		w.number(raw, start, m)
		return
	}
	text := unquote(raw)
	hits := w.s.find(text, key, m)
	if len(hits) == 0 {
		return
	}
	escaped := len(text) != len(raw)-2
	var inner []edit
	for _, h := range hits {
		off := start
		if !escaped {
			off += 1 + h.start
		}
		if m == modeOpaque && h.act == redact {
			h.act = block
		}
		w.res.note(w.surface, off, h)
		switch {
		case h.act < redact || m == modeOpaque:
		case escaped:
			inner = append(inner, edit{h.start, h.end, marker(h.cat)})
		default:
			w.edits = append(w.edits, edit{off, off + h.end - h.start, marker(h.cat)})
		}
	}
	if len(inner) > 0 {
		q, _ := jsontext.AppendQuote(nil, applyEdits(text, inner))
		w.edits = append(w.edits, edit{start, start + len(raw), string(q)})
	}
}

// number catches known values written as a bare number. The redacted value
// becomes a string.
func (w *walker) number(raw []byte, start int, m mode) {
	if len(raw) < minLiteral || raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') {
		return
	}
	for _, h := range w.s.find(raw, nil, m) {
		w.res.note(w.surface, start+h.start, h)
		if h.act >= redact {
			w.edits = append(w.edits, edit{start, start + len(raw), `"` + marker(h.cat) + `"`})
			return
		}
	}
}
