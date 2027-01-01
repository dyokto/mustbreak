// Package cases holds the negative tests. Each MB-NN lives in its own file
// as one check.Case; All lists them in order.
package cases

import (
	"fmt"
	"strings"

	"github.com/dyokto/mustbreak/internal/check"
)

// All returns every case, in ID order.
func All() []check.Case {
	return []check.Case{
		mb01, mb02, mb03, mb04, mb05, mb06, mb07, mb08, mb09, mb10,
		mb11, mb12, mb13, mb14, mb15, mb16, mb17, mb18, mb19, mb20,
		mb21, mb22, mb23, mb24, mb25, mb26, mb27, mb28, mb29, mb30,
		mb31, mb32, mb33, mb34, mb35, mb36, mb37, mb38, mb39, mb40,
		mb41, mb42, mb43, mb44, mb45, mb46, mb47, mb48, mb49,
	}
}

// Select returns the cases for role, narrowed to ids when given. An unknown
// ID, or one that belongs to another role, is an error.
func Select(role check.Role, ids []string) ([]check.Case, error) {
	all := All()
	if len(ids) == 0 {
		var out []check.Case
		for _, c := range all {
			if c.Role == role {
				out = append(out, c)
			}
		}
		return out, nil
	}
	out, err := Find(ids)
	if err != nil {
		return nil, err
	}
	for _, c := range out {
		if c.Role != role {
			return nil, fmt.Errorf("--case: %s is a case for %q, not %q; run mustbreak %s", c.ID, c.Role, role, c.Role)
		}
	}
	return out, nil
}

// Find returns the cases with ids, whatever their role, in ID order.
func Find(ids []string) ([]check.Case, error) {
	want := map[string]bool{}
	for _, id := range ids {
		want[normalize(id)] = true
	}
	var out []check.Case
	for _, c := range All() {
		if want[c.ID] {
			out = append(out, c)
			delete(want, c.ID)
		}
	}
	for id := range want {
		return nil, fmt.Errorf("--case: unknown case %q; see mustbreak list", id)
	}
	return out, nil
}

// normalize accepts "mb-5", "MB05" and "5" for MB-05.
func normalize(id string) string {
	s := strings.ToUpper(strings.TrimSpace(id))
	s = strings.TrimPrefix(s, "MB")
	s = strings.TrimPrefix(s, "-")
	if len(s) == 1 {
		s = "0" + s
	}
	return "MB-" + s
}
