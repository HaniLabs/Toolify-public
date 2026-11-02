// Package language validates bounded language preferences shared by page
// configuration and explicitly configured HTTP operations.
package language

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// This accepts a bounded subset of BCP 47 syntax, not a language registry or
// locale canonicalizer. Wildcards, user-supplied weights and private-use-only
// tags and extension sequences are unavailable. Spelling/case are retained for repeatable configuration.
var tag = regexp.MustCompile(`^[A-Za-z]{2,3}(?:-[A-Za-z]{4})?(?:-(?:[A-Za-z]{2}|[0-9]{3}))?(?:-(?:[A-Za-z0-9]{5,8}|[0-9][A-Za-z0-9]{3})){0,3}$`)

func Validate(tags []string) error {
	if tags == nil {
		return nil
	}
	if len(tags) < 1 || len(tags) > 6 {
		return errors.New("languages requires 1..6 preference-ordered language tags")
	}
	seen := map[string]bool{}
	for _, value := range tags {
		key := strings.ToLower(value)
		if len(value) > 63 || !tag.MatchString(value) || seen[key] {
			return errors.New("languages requires unique bounded tags without weights, wildcards or header syntax")
		}
		parts := map[string]bool{}
		for _, part := range strings.Split(key, "-")[1:] {
			if parts[part] {
				return errors.New("language tag repeats a subtag")
			}
			parts[part] = true
		}
		seen[key] = true
	}
	return nil
}

// Header applies descending quality weights, matching Chromium's generated
// Accept-Language ordering for the measured bounded preference list.
func Header(tags []string) string {
	values := make([]string, len(tags))
	for i, value := range tags {
		values[i] = value
		if i > 0 {
			values[i] = fmt.Sprintf("%s;q=0.%d", value, 10-i)
		}
	}
	return strings.Join(values, ",")
}
