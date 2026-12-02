package cipher_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strings"
	"testing"
)

// exampleMarker matches the doc marker that binds a ```go block to the
// Example function whose body (or snippet region) it must equal.
var exampleMarker = regexp.MustCompile(`^<!--\s*example:\s*([A-Za-z_][A-Za-z0-9_]*)\s*-->$`)

// TestDocsExamples guards docs/sdk-guide.md against drift from the compiled
// examples in this package. Every ```go block must carry an
// "<!-- example: Name -->" marker, Name must be an Example function, and the
// block must equal that function's body or its snippet:start/snippet:end
// region.
func TestDocsExamples(t *testing.T) {
	const guide = "../../docs/sdk-guide.md"

	raw, err := os.ReadFile(guide)
	if err != nil {
		t.Fatalf("%s: read guide: %v", guide, err)
	}
	examples := loadExamples(t)
	lines := strings.Split(string(raw), "\n")

	markers := 0
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "```go" {
			continue
		}
		fenceLine := i + 1

		// The marker is the nearest non-blank line above the fence.
		j := i - 1
		for j >= 0 && strings.TrimSpace(lines[j]) == "" {
			j--
		}
		name := ""
		if j >= 0 {
			if m := exampleMarker.FindStringSubmatch(strings.TrimSpace(lines[j])); m != nil {
				name = m[1]
			}
		}

		var snippet []string
		i++
		for i < len(lines) && strings.TrimSpace(lines[i]) != "```" {
			snippet = append(snippet, lines[i])
			i++
		}
		if i >= len(lines) {
			t.Fatalf("%s:%d: unterminated go block", guide, fenceLine)
		}

		if name == "" {
			t.Errorf("%s:%d: unmarked go block", guide, fenceLine)
			continue
		}
		markers++

		body, ok := examples[name]
		if !ok {
			t.Errorf("%s:%d: no such example %s", guide, fenceLine, name)
			continue
		}
		if normalize(body) != normalize(strings.Join(snippet, "\n")) {
			t.Errorf("%s:%d: snippet differs from %s", guide, fenceLine, name)
		}
	}

	if markers == 0 {
		t.Fatalf("%s: no example markers found", guide)
	}
}

// loadExamples parses every *_test.go in the package directory and returns
// the body (or snippet region) of each Example function by name.
func loadExamples(t *testing.T) map[string]string {
	t.Helper()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	examples := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil {
				continue
			}
			if !strings.HasPrefix(fn.Name.Name, "Example") {
				continue
			}
			start := fset.Position(fn.Body.Lbrace).Offset + 1
			end := fset.Position(fn.Body.Rbrace).Offset
			examples[fn.Name.Name] = exampleSnippet(t, string(src[start:end]))
		}
	}
	return examples
}

// exampleSnippet returns the lines between // snippet:start and
// // snippet:end, or the whole body when neither marker is present.
func exampleSnippet(t *testing.T, body string) string {
	t.Helper()

	lines := strings.Split(body, "\n")
	start, end := -1, -1
	for i, line := range lines {
		switch strings.TrimSpace(line) {
		case "// snippet:start":
			start = i
		case "// snippet:end":
			end = i
		}
	}
	if start < 0 && end < 0 {
		return body
	}
	if start < 0 || end <= start {
		t.Fatalf("unbalanced // snippet markers in example body")
	}
	return strings.Join(lines[start+1:end], "\n")
}

// normalize strips per-line leading and trailing whitespace and drops blank
// lines at both ends, so guide indentation cannot cause a false failure.
func normalize(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSpace(line)
	}
	for len(lines) > 0 && lines[0] == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n")
}
