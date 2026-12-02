package mcp

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestDocsTools checks the <!-- mcp-tools --> table in docs/mcp.md against the
// server's registered tool set. The contract is
// specs/008-context7-readiness/contracts/docs-markers.md.

const mcpGuidePath = "../../docs/mcp.md"

var (
	mcpToolsMarker = regexp.MustCompile(`^<!--\s*mcp-tools\s*-->$`)
	backtickValue  = regexp.MustCompile("`([^`]+)`")
)

type documentedTool struct {
	name     string
	required []string
	line     int
}

func TestDocsTools(t *testing.T) {
	documented := parseMCPToolTable(t, mcpGuidePath)
	registered := (&Server{}).ListTools()

	wantNames := make(map[string]bool, len(registered))
	wantRequired := make(map[string][]string, len(registered))
	for _, tool := range registered {
		wantNames[tool.Name] = true
		wantRequired[tool.Name] = schemaRequired(t, tool)
	}

	gotNames := make(map[string]bool, len(documented))
	for _, tool := range documented {
		if gotNames[tool.name] {
			t.Errorf("%s:%d: duplicate tool row %q", mcpGuidePath, tool.line, tool.name)
		}
		gotNames[tool.name] = true
	}
	for name := range wantNames {
		if !gotNames[name] {
			t.Errorf("%s: registered tool %q is missing from the table", mcpGuidePath, name)
		}
	}
	for name := range gotNames {
		if !wantNames[name] {
			t.Errorf("%s: table lists %q, which the server does not register", mcpGuidePath, name)
		}
	}
	if t.Failed() {
		return
	}

	for _, tool := range documented {
		want := append([]string(nil), wantRequired[tool.name]...)
		got := append([]string(nil), tool.required...)
		sort.Strings(want)
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s:%d: %s required inputs = %v, want %v", mcpGuidePath, tool.line, tool.name, got, want)
		}
	}
}

func schemaRequired(t *testing.T, tool Tool) []string {
	t.Helper()
	raw, ok := tool.InputSchema["required"]
	if !ok {
		return nil
	}
	switch values := raw.(type) {
	case []string:
		return values
	case []interface{}:
		out := make([]string, 0, len(values))
		for _, value := range values {
			s, ok := value.(string)
			if !ok {
				t.Fatalf("%s required contains %T, want string", tool.Name, value)
			}
			out = append(out, s)
		}
		return out
	default:
		t.Fatalf("%s required has type %T, want an array", tool.Name, raw)
		return nil
	}
}

func parseMCPToolTable(t *testing.T, path string) []documentedTool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	marker := -1
	for i, line := range lines {
		if mcpToolsMarker.MatchString(strings.TrimSpace(line)) {
			marker = i
			break
		}
	}
	if marker < 0 {
		t.Fatalf("%s: no <!-- mcp-tools --> marker found", path)
	}

	i := marker + 1
	for i < len(lines) && strings.TrimSpace(lines[i]) == "" {
		i++
	}
	if i >= len(lines) || !strings.HasPrefix(strings.TrimSpace(lines[i]), "|") {
		t.Fatalf("%s:%d: mcp-tools marker must be followed by a markdown table", path, marker+1)
	}

	var rows []string
	for ; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|"); i++ {
		rows = append(rows, lines[i])
	}
	if len(rows) < 2 {
		t.Fatalf("%s:%d: mcp-tools table needs a header and at least one row", path, marker+1)
	}
	if !isTableSeparator(rows[1]) {
		t.Fatalf("%s:%d: mcp-tools table is missing its header separator", path, marker+1)
	}

	var tools []documentedTool
	for offset, row := range rows[2:] {
		line := marker + 1 + offset + 3
		cells := splitTableRow(row)
		if len(cells) != 3 {
			t.Fatalf("%s:%d: tool row has %d columns, want 3", path, line, len(cells))
		}
		names := backtickValue.FindAllStringSubmatch(cells[0], -1)
		if len(names) != 1 {
			t.Fatalf("%s:%d: tool cell must hold one backticked name: %q", path, line, cells[0])
		}
		tool := documentedTool{name: names[0][1], line: line}
		for _, match := range backtickValue.FindAllStringSubmatch(cells[1], -1) {
			tool.required = append(tool.required, match[1])
		}
		tools = append(tools, tool)
	}
	if len(tools) == 0 {
		t.Fatalf("%s:%d: mcp-tools table has no tool rows", path, marker+1)
	}
	return tools
}

func splitTableRow(row string) []string {
	trimmed := strings.TrimSpace(row)
	trimmed = strings.TrimPrefix(trimmed, "|")
	trimmed = strings.TrimSuffix(trimmed, "|")
	parts := strings.Split(trimmed, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func isTableSeparator(row string) bool {
	cells := splitTableRow(row)
	if len(cells) == 0 {
		return false
	}
	for _, cell := range cells {
		if cell == "" || strings.Trim(cell, "-:") != "" {
			return false
		}
	}
	return true
}
