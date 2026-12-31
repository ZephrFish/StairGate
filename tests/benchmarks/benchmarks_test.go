package benchmarks

import "testing"

func TestQuartilesInterpolate(t *testing.T) {
	r := &Report{}
	r.add("x", "s", "", []float64{4, 1, 3, 2})
	m := r.Measurements[0]
	if m.Median != 2.5 || m.P25 != 1.75 || m.P75 != 3.25 || m.Min != 1 || m.Max != 4 || m.Samples != 4 {
		t.Errorf("got %+v", m)
	}
	r.add("one", "s", "", []float64{7})
	if m := r.Measurements[1]; m.Median != 7 || m.P75 != 7 {
		t.Errorf("one sample: %+v", m)
	}
}
