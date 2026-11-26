package entities

import (
	"regexp"
	"strings"
	"unicode"
)

var apostrophes = strings.NewReplacer("’", "'", "‘", "'", "ʻ", "'", "ʼ", "'", "`", "'")

// smartSearchPatterns expands a query into bounded literal patterns for the
// writing variants commonly seen in Uzbek records. The first pattern also
// tolerates a single mistyped, omitted or extra character for 5–24 character
// words. Keeping the expansion bounded avoids turning this into an arbitrary
// user-supplied regex or an unbounded fuzzy scan.
func smartSearchPatterns(query string) []string {
	q := strings.TrimSpace(apostrophes.Replace(query))
	if q == "" {
		return []string{""}
	}
	variants := []string{q, uzCyrToLatin(q), uzLatinToCyr(q)}
	seen := map[string]bool{}
	out := make([]string, 0, 32)
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			return
		}
		seen[raw] = true
		out = append(out, apostropheAwareRegex(raw))
	}
	for _, v := range variants {
		add(v)
	}

	r := []rune(q)
	if len(r) >= 5 && len(r) <= 24 {
		limit := len(r)
		if limit > 12 {
			limit = 12
		}
		for i := 0; i < limit && len(out) < 40; i++ {
			// One wrong character.
			out = append(out, apostropheAwareRegex(string(r[:i]))+"."+apostropheAwareRegex(string(r[i+1:])))
			// One omitted character in the stored value.
			out = append(out, apostropheAwareRegex(string(r[:i]))+apostropheAwareRegex(string(r[i+1:])))
		}
		// One extra character in the stored value.
		for i := 1; i < len(r) && i < 8 && len(out) < 48; i++ {
			out = append(out, apostropheAwareRegex(string(r[:i]))+".?"+apostropheAwareRegex(string(r[i:])))
		}
	}
	return out
}

func apostropheAwareRegex(value string) string {
	parts := strings.Split(apostrophes.Replace(value), "'")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	return strings.Join(parts, "['’‘ʻʼ`]?")
}

func uzCyrToLatin(s string) string {
	replacer := strings.NewReplacer(
		"ў", "o'", "Ў", "O'", "ғ", "g'", "Ғ", "G'", "қ", "q", "Қ", "Q", "ҳ", "h", "Ҳ", "H",
		"ш", "sh", "Ш", "Sh", "ч", "ch", "Ч", "Ch", "ё", "yo", "Ё", "Yo", "ю", "yu", "Ю", "Yu", "я", "ya", "Я", "Ya",
		"а", "a", "б", "b", "в", "v", "г", "g", "д", "d", "е", "e", "ж", "j", "з", "z", "и", "i", "й", "y", "к", "k", "л", "l", "м", "m", "н", "n", "о", "o", "п", "p", "р", "r", "с", "s", "т", "t", "у", "u", "ф", "f", "х", "x", "ц", "s", "э", "e", "ъ", "'", "ь", "",
	)
	return replacer.Replace(s)
}

func uzLatinToCyr(s string) string {
	s = strings.ToLower(apostrophes.Replace(s))
	replacer := strings.NewReplacer("o'", "ў", "g'", "ғ", "sh", "ш", "ch", "ч", "yo", "ё", "yu", "ю", "ya", "я")
	s = replacer.Replace(s)
	m := map[rune]rune{'a': 'а', 'b': 'б', 'd': 'д', 'e': 'е', 'f': 'ф', 'g': 'г', 'h': 'ҳ', 'i': 'и', 'j': 'ж', 'k': 'к', 'l': 'л', 'm': 'м', 'n': 'н', 'o': 'о', 'p': 'п', 'q': 'қ', 'r': 'р', 's': 'с', 't': 'т', 'u': 'у', 'v': 'в', 'x': 'х', 'y': 'й', 'z': 'з'}
	return strings.Map(func(r rune) rune {
		if v, ok := m[unicode.ToLower(r)]; ok {
			return v
		}
		return r
	}, s)
}
