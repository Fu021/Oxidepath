package oxidepath_compat_domain

import (
	"errors"
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/component/trie"
)

func CheckDomain(domain string) ([]string, error) {
	labels, err := trie.ValidAndSplitDomain(domain)
	if err == nil {
		return labels, nil
	}
	prefix := fmt.Sprintf("%s %q: ", trie.ErrInvalidDomain, domain)
	reason, ok := strings.CutPrefix(err.Error(), prefix)
	if !ok || !errors.Is(err, trie.ErrInvalidDomain) {
		return nil, fmt.Errorf("unexpected domain error: %w", err)
	}
	return nil, errors.New("ErrInvalidDomain: " + reason)
}
