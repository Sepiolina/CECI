package backup

import (
	"slices"
	"testing"
)

func TestNewestFirst(t *testing.T) {
	want := []string{
		"ceci-20261226-000000.db",
		"ceci-20261225-100000-10.db",
		"ceci-20261225-100000-2.db.age",
		"ceci-20261225-100000-1.db",
		"ceci-20261225-100000.db.age",
		"ceci-20261224-235959.db",
	}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortFunc(got, func(a, b string) int {
		if newer(a, b) {
			return -1
		}
		return 1
	})
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}
