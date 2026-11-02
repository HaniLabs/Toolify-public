package collector

import (
	"testing"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

func evidenceRows(t testing.TB, store *evidence.Store, account string, q evidence.Query) []evidence.Event {
	t.Helper()
	rows, err := store.Search(account, q)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}
