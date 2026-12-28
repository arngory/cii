package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	docLink    = regexp.MustCompile(`\]\(([^)#\s]*)(?:#[^)\s]*)?\)`)
	docHeading = regexp.MustCompile(`^#+ `)
)

func docShape(text string) (shape []string) {
	code := false
	for line := range strings.Lines(text) {
		switch {
		case strings.HasPrefix(line, "```"):
			code = !code
			shape = append(shape, "```")
		case code:
		case strings.HasPrefix(line, "|"):
			shape = append(shape, "|")
		default:
			if h := docHeading.FindString(line); h != "" {
				shape = append(shape, h)
			}
		}
	}
	return shape
}

func TestDocsAreTranslated(t *testing.T) {
	root := filepath.Join("..", "..")
	pairs := map[string]string{"README.md": "README.ru.md", "CREDITS.md": "CREDITS.ru.md"}
	for _, dir := range []string{"docs", "docs/catalogs"} {
		for _, lang := range []string{dir, strings.Replace(dir, "docs", "docs/ru", 1)} {
			files, err := filepath.Glob(filepath.Join(root, lang, "*.md"))
			if err != nil || len(files) == 0 {
				t.Fatalf("no documents in %s: %v", lang, err)
			}
			for _, f := range files {
				if name := filepath.Base(f); name != "RELEASE_NOTES_TEMPLATE.md" {
					pairs[dir+"/"+name] = strings.Replace(dir, "docs", "docs/ru", 1) + "/" + name
				}
			}
		}
	}
	for en, ru := range pairs {
		var shapes [2]string
		for i, name := range []string{en, ru} {
			path := filepath.Join(root, filepath.FromSlash(name))
			b, err := os.ReadFile(path)
			if err != nil {
				t.Error(err)
				continue
			}
			shapes[i] = strings.Join(docShape(string(b)), "")
			for _, m := range docLink.FindAllStringSubmatch(string(b), -1) {
				if m[1] == "" || strings.Contains(m[1], "://") {
					continue
				}
				if _, err := os.Stat(filepath.Join(filepath.Dir(path), filepath.FromSlash(m[1]))); err != nil {
					t.Errorf("%s links to a missing %s", name, m[1])
				}
			}
		}
		if shapes[0] != shapes[1] {
			t.Errorf("%s and %s differ in headings, tables or code blocks", en, ru)
		}
	}
}
