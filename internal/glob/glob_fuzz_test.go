// Copyright The nri-supply-chain Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package glob_test

import (
	"regexp"
	"testing"

	"github.com/saschagrunert/nri-supply-chain/internal/glob"
)

func FuzzGlobToRegex(f *testing.F) {
	f.Add("*")
	f.Add("*.example.com")
	f.Add("foo?bar")
	f.Add("[abc]")
	f.Add("[!abc]")
	f.Add("foo\\*bar")
	f.Add("**/*.json")
	f.Add("")
	f.Add("[a-z]")
	f.Add("test[")
	f.Add("[[:][:]")

	f.Fuzz(func(t *testing.T, pattern string) {
		result := glob.ToRegex(pattern)

		_, err := regexp.Compile(result)
		if err != nil {
			t.Errorf("ToRegex(%q) produced invalid regexp %q: %v", pattern, result, err)
		}
	})
}

func FuzzNegatedClassNeverMatchesSlash(f *testing.F) {
	f.Add("abc")
	f.Add("/")
	f.Add("a-z")
	f.Add(`\]`)

	f.Fuzz(func(t *testing.T, members string) {
		for _, negation := range []string{"^", "!"} {
			pattern := "[" + negation + members + "]"

			matched, err := glob.Match(pattern, "/")
			if err != nil {
				continue
			}

			if matched {
				t.Errorf("negated class %q matched '/'", pattern)
			}
		}
	})
}
