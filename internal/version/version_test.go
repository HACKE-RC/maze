package version

import "testing"

func TestParse(t *testing.T) {
	releases := map[string]Release{
		"v0.2.0":  {0, 2, 0},
		"1.10.3":  {1, 10, 3},
		"v12.0.1": {12, 0, 1},
	}
	for in, want := range releases {
		if got, ok := Parse(in); !ok || got != want {
			t.Errorf("Parse(%q) = %v, %v; want %v", in, got, ok, want)
		}
	}

	notReleases := []string{
		"",
		"(devel)",
		"v0.2",
		"v0.2.0.1",
		"v0.2.0-rc1",
		"v0.1.0+dirty",
		"v0.0.0-20261128200304-2a6b2880792a",
		"v-1.0.0",
		"v+1.0.0",
	}
	for _, in := range notReleases {
		if got, ok := Parse(in); ok {
			t.Errorf("Parse(%q) = %v, want not a release", in, got)
		}
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"0.2.0", "0.1.0", true},
		{"0.10.0", "0.9.0", true}, // numeric, not text, comparison
		{"1.0.0", "0.99.99", true},
		{"0.1.1", "0.1.0", true},
		{"0.1.0", "0.1.0", false},
		{"0.1.0", "0.2.0", false},
		{"0.9.0", "0.10.0", false},
	}
	for _, c := range cases {
		a, _ := Parse(c.a)
		b, _ := Parse(c.b)
		if got := a.Newer(b); got != c.want {
			t.Errorf("%s newer than %s = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
