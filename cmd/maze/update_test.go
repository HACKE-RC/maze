package main

import "testing"

func TestToolchainAware(t *testing.T) {
	for v, want := range map[string]bool{
		"":                   false, // Go before 1.16
		"go1.18.1":           false,
		"go1.20.14":          false,
		"go1.21.0":           true,
		"go1.21rc2":          true,
		"go1.27.4":           true,
		"go2.0":              true,
		"devel go1.28-abc12": true,
	} {
		if got := toolchainAware(v); got != want {
			t.Errorf("toolchainAware(%q) = %v, want %v", v, got, want)
		}
	}
}
