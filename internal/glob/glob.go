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

// Package glob provides glob-to-regex pattern matching for supply chain policy evaluation.
package glob

import (
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
)

const maxCachedPatterns = 10000

// ErrInvalidCharClass indicates a '[...]' character class that does not form
// a valid class (e.g. a reversed range "[z-a]").
var ErrInvalidCharClass = errors.New("invalid character class")

var (
	compiledPatterns sync.Map     //nolint:gochecknoglobals // cache compiled regexps
	cachedCount      atomic.Int64 //nolint:gochecknoglobals // tracks compiledPatterns size
)

// ResetCache clears the compiled regexp cache. Call this after a config reload
// so stale patterns from old policies do not persist.
// The Clear/Store sequence is not atomic, so cachedCount may briefly drift by
// ~1 under concurrent access. This is benign because maxCachedPatterns is a
// soft limit.
func ResetCache() {
	compiledPatterns.Clear()
	cachedCount.Store(0)
}

// Match reports whether text matches the glob pattern.
// '*' matches non-'/' characters, '**' matches any characters including '/'.
// Compiled regexps are cached for repeated calls with the same pattern.
func Match(pattern, text string) (bool, error) {
	re, err := compile(pattern)
	if err != nil {
		return false, fmt.Errorf("compiling glob pattern %q: %w", pattern, err)
	}

	return re.MatchString(text), nil
}

func compile(pattern string) (*regexp.Regexp, error) {
	if cached, ok := compiledPatterns.Load(pattern); ok {
		if compiled, ok := cached.(*regexp.Regexp); ok {
			return compiled, nil
		}
	}

	err := Validate(pattern)
	if err != nil {
		return nil, err
	}

	compiled, err := regexp.Compile("^" + ToRegex(pattern) + "$")
	if err != nil {
		return nil, fmt.Errorf("compiling regexp: %w", err)
	}

	if cachedCount.Load() < maxCachedPatterns {
		if _, loaded := compiledPatterns.LoadOrStore(pattern, compiled); !loaded {
			cachedCount.Add(1)
		}
	}

	return compiled, nil
}

// Validate reports an error if pattern contains a terminated '[...]'
// character class that does not compile (e.g. "[z-a]" or "[[:alpha:]]").
// An unterminated '[' is a literal and is accepted.
func Validate(pattern string) error {
	runes := []rune(pattern)

	for idx := 0; idx < len(runes); idx++ {
		switch runes[idx] {
		case '\\':
			idx++
		case '[':
			end := findBracketEnd(runes, idx)
			if end < 0 {
				continue
			}

			_, err := regexp.Compile(escapeCharClass(runes[idx : end+1]))
			if err != nil {
				return fmt.Errorf("%w %q", ErrInvalidCharClass, string(runes[idx:end+1]))
			}

			idx = end
		}
	}

	return nil
}

// ToRegex converts a glob pattern to a regex string, consistent with
// path.Match semantics: '*' matches non-'/' characters, '**' matches any
// characters including '/', '?' matches a single non-'/' character, and
// '[...]' character classes have backslash escapes consumed to prevent
// glob/regex semantic divergence (e.g. [\d] in glob matches only 'd', not
// the regex digit class). Negated classes ('[^...]' or '[!...]') never match
// '/', so they cannot be used to cross a path segment. An unterminated '['
// is a literal. A class rejected by Validate is quoted literally so the
// result always compiles; Match rejects such patterns.
func ToRegex(pattern string) string {
	var builder strings.Builder

	runes := []rune(pattern)

	for idx := 0; idx < len(runes); idx++ {
		switch runes[idx] {
		case '\\':
			if idx+1 < len(runes) {
				idx++
				builder.WriteString(regexp.QuoteMeta(string(runes[idx])))
			} else {
				builder.WriteString(regexp.QuoteMeta(`\`))
			}
		case '*':
			var starExpr string

			starExpr, idx = expandStar(runes, idx)
			builder.WriteString(starExpr)
		case '?':
			builder.WriteString("[^/]")
		case '[':
			converted, end := convertBracketExpr(runes, idx)
			builder.WriteString(converted)

			if end > idx {
				idx = end
			}
		default:
			builder.WriteString(regexp.QuoteMeta(string(runes[idx])))
		}
	}

	return builder.String()
}

func expandStar(runes []rune, idx int) (expr string, newIdx int) {
	if idx+1 < len(runes) && runes[idx+1] == '*' {
		return ".*", idx + 1
	}

	return "[^/]*", idx
}

func convertBracketExpr(runes []rune, idx int) (converted string, end int) {
	end = findBracketEnd(runes, idx)
	if end < 0 {
		return regexp.QuoteMeta("["), idx
	}

	class := escapeCharClass(runes[idx : end+1])

	_, compileErr := regexp.Compile(class)
	if compileErr != nil {
		var escaped strings.Builder

		for _, r := range runes[idx : end+1] {
			escaped.WriteString(regexp.QuoteMeta(string(r)))
		}

		return escaped.String(), end
	}

	return class, end
}

func escapeCharClass(runes []rune) string {
	var builder strings.Builder

	start := writeClassOpening(&builder, runes)

	for idx := start; idx < len(runes)-1; idx++ {
		if runes[idx] == '\\' && idx+1 < len(runes)-1 {
			idx++

			ch := runes[idx]
			if ch == '\\' || ch == ']' || ch == '-' || ch == '^' {
				builder.WriteRune('\\')
			}

			builder.WriteRune(ch)
		} else {
			builder.WriteRune(runes[idx])
		}
	}

	builder.WriteRune(runes[len(runes)-1])

	return quoteOpenNamedClasses(builder.String())
}

// quoteOpenNamedClasses escapes each literal '[' followed by ':' in class
// that has no ":]" after it in class. Go's regexp parser looks for the ":]"
// of a "[:name:]" class beyond the end of the enclosing class, so the class
// would otherwise compile on its own but fail when followed by a ":]"
// elsewhere in the pattern (e.g. "[[:][:]"). A '[' is a literal in a class
// either way, so the escape never changes what the class matches.
func quoteOpenNamedClasses(class string) string {
	var builder strings.Builder

	for idx := 0; idx < len(class); idx++ {
		switch {
		case class[idx] == '\\' && idx+1 < len(class):
			builder.WriteString(class[idx : idx+2])

			idx++
		case idx > 0 && class[idx] == '[' && strings.HasPrefix(class[idx+1:], ":") &&
			!strings.Contains(class[idx+2:], ":]"):
			builder.WriteString(`\[`)
		default:
			builder.WriteByte(class[idx])
		}
	}

	return builder.String()
}

// writeClassOpening writes the opening bracket, translating a leading '!' or
// '^' into a negation that never matches '/' (mirroring '?'), and escapes a
// leading literal ']'. A '-' leading a negated class is a literal too, so it
// is escaped: after the inserted '/' it would otherwise start a range ("[!-~]"
// must not become "[^/-~]"). It returns the index of the first unprocessed
// member.
func writeClassOpening(builder *strings.Builder, runes []rune) int {
	builder.WriteRune(runes[0])

	start := 1

	if len(runes) > 2 && isClassNegation(runes[1]) {
		builder.WriteString("^/")

		start = 2

		if start < len(runes)-1 && runes[start] == '-' {
			builder.WriteString(`\-`)

			start++
		}
	}

	if start < len(runes)-1 && runes[start] == ']' {
		builder.WriteString(`\]`)

		start++
	}

	return start
}

// ValidateField validates the pattern of a configuration field like Validate
// and warns when it negates a character class with '!', whose meaning changed
// from earlier releases.
func ValidateField(field, pattern string) error {
	err := Validate(pattern)
	if err != nil {
		return err
	}

	if HasBangNegation(pattern) {
		slog.Warn("Pattern uses a \"[!...]\" character class, which negates the class; "+
			"earlier releases matched \"!\" literally",
			"field", field,
			"pattern", pattern,
		)
	}

	return nil
}

// HasBangNegation reports whether pattern contains a character class negated
// with '!' (e.g. "[!x]"). Earlier releases matched such a class literally, so
// callers warn about these patterns to surface the changed meaning.
func HasBangNegation(pattern string) bool {
	runes := []rune(pattern)

	for idx := 0; idx < len(runes); idx++ {
		switch runes[idx] {
		case '\\':
			idx++
		case '[':
			if idx+1 < len(runes) && runes[idx+1] == '!' && findBracketEnd(runes, idx) > idx {
				return true
			}
		}
	}

	return false
}

func isClassNegation(r rune) bool {
	return r == '^' || r == '!'
}

func findBracketEnd(runes []rune, start int) int {
	idx := start + 1
	if idx < len(runes) && isClassNegation(runes[idx]) {
		idx++
	}

	if idx < len(runes) && runes[idx] == ']' {
		idx++
	}

	for idx < len(runes) {
		if runes[idx] == '\\' && idx+1 < len(runes) {
			idx += 2

			continue
		}

		if runes[idx] == ']' {
			return idx
		}

		idx++
	}

	return -1
}
