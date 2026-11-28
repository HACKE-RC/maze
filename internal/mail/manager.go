package mail

import (
	"context"
	"sort"
	"sync"

	"github.com/HACKE-RC/maze/internal/vault"
)

// SearchAcrossAccounts fans out SearchMessages across accounts concurrently, returning merged results sorted newest-first
// alongside any non-fatal per-account errors.
func SearchAcrossAccounts(ctx context.Context, accounts []vault.Account, params SearchParams) ([]MessageSummary, []AccountError) {
	limit := params.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		merged  []MessageSummary
		accErrs []AccountError
		sem     = make(chan struct{}, 6) // bound parallel IMAP connections
	)

	for _, acc := range accounts {
		if !acc.Enabled {
			continue
		}
		wg.Add(1)
		go func(a vault.Account) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			msgs, err := SearchMessages(ctx, a, params)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				accErrs = append(accErrs, AccountError{
					AccountID: a.ID,
					Error:     err.Error(),
				})
				return
			}
			merged = append(merged, msgs...)
		}(acc)
	}
	wg.Wait()

	sort.Slice(merged, func(i, j int) bool {
		if !merged[i].Date.Equal(merged[j].Date) {
			return merged[i].Date.After(merged[j].Date)
		}
		return merged[i].UID > merged[j].UID
	})
	if len(merged) > limit {
		merged = merged[:limit]
	}
	if merged == nil {
		merged = []MessageSummary{}
	}
	return merged, accErrs
}
