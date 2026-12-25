package internal_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestArchitectureBoundaries enforces Clean Architecture dependency rules using Go's AST parser:
//   - internal/limiter MUST remain pure domain/algorithm code and NEVER import net/http,
//     cmd/, internal/proxy, or internal/shadow.
//   - go.mod MUST contain zero external third-party dependencies (pure Go stdlib).
func TestArchitectureBoundaries(t *testing.T) {
	limiterDir := filepath.Join(".", "limiter")
	entries, err := os.ReadDir(limiterDir)
	if err != nil {
		t.Fatalf("failed to read %s: %v", limiterDir, err)
	}

	forbiddenPrefixes := []string{
		"net/http",
		"github.com/naufalandya/tokenforge-gateway/cmd",
		"github.com/naufalandya/tokenforge-gateway/internal/proxy",
		"github.com/naufalandya/tokenforge-gateway/internal/shadow",
	}

	fset := token.NewFileSet()
	checkedFiles := 0

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		fullPath := filepath.Join(limiterDir, entry.Name())
		fileAST, parseErr := parser.ParseFile(fset, fullPath, nil, parser.ImportsOnly)
		if parseErr != nil {
			t.Fatalf("failed to parse %s: %v", fullPath, parseErr)
		}
		checkedFiles++

		for _, imp := range fileAST.Imports {
			importPath, unquoteErr := strconv.Unquote(imp.Path.Value)
			if unquoteErr != nil {
				t.Fatalf("invalid import literal %s in %s: %v", imp.Path.Value, fullPath, unquoteErr)
			}
			for _, forbidden := range forbiddenPrefixes {
				if importPath == forbidden || strings.HasPrefix(importPath, forbidden+"/") {
					t.Errorf("architecture violation: %s imports forbidden package %q", fullPath, importPath)
				}
			}
		}
	}

	if checkedFiles == 0 {
		t.Fatalf("expected at least one .go file in %s", limiterDir)
	}
}

func TestZeroExternalDependencies(t *testing.T) {
	goModPath := filepath.Join("..", "go.mod")
	data, err := os.ReadFile(goModPath)
	if err != nil {
		t.Fatalf("failed to read go.mod: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "require") {
			t.Errorf("go.mod must have zero external dependencies, found: %q", trimmed)
		}
	}
}
