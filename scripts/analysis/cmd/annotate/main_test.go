package main

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestParseGo(t *testing.T) {
	profile := "mode: count\n" +
		"example.com/m/a.go:3.14,5.2 2 7\n" +
		"example.com/m/a.go:5.2,7.1 1 0\n" +
		"example.com/m/b/b.go:1.1,1.20 1 3\n"
	files, err := parse(strings.NewReader(profile))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]block{
		// The second block ends at column 1, so it stops on line 6.
		"example.com/m/a.go":   {{3, 5, 7}, {5, 6, 0}},
		"example.com/m/b/b.go": {{1, 1, 3}},
	}
	if !reflect.DeepEqual(files, want) {
		t.Errorf("parse = %v, want %v", files, want)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct{ profile, want string }{
		{"SF:/x.c\nDA:1,1\n", `unknown format (starts with "SF:/x.c")`},
		{"", `unknown format (starts with "")`},
		// A profile with no newline, longer than a line can be.
		{"<?xml" + strings.Repeat(" ", 1<<20), `unknown format (starts with "<?xml `},
		{"mode: count\nexample.com/m/a.go 3 7\n", "line 2: malformed block"},
		{"mode: count\nexample.com/m/a.go:3.14,5.2 2\n", "line 2: malformed block"},
	}
	for _, tc := range tests {
		_, err := parse(strings.NewReader(tc.profile))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parse(%.20q) error = %v, want %q", tc.profile, err, tc.want)
		}
	}
}

func TestLineCounts(t *testing.T) {
	// Line 2's counts rise and line 4's fall.
	got := lineCounts([]block{{1, 2, 3}, {2, 2, 8}, {4, 4, 5}, {4, 4, 0}})
	want := map[int]lineCount{1: {3, 3}, 2: {8, 3}, 4: {5, 0}}
	if !maps.Equal(got, want) {
		t.Errorf("lineCounts = %v, want %v", got, want)
	}
}

func TestMatch(t *testing.T) {
	files := map[string][]block{
		"example.com/m/zip.go":       nil,
		"example.com/m/a/manager.go": nil,
		"example.com/m/b/manager.go": nil,
	}
	tests := []struct {
		suffix string
		want   []string
	}{
		{"zip.go", []string{"example.com/m/zip.go"}},
		{"ip.go", nil},
		{"example.com/m/zip.go", []string{"example.com/m/zip.go"}},
		{"a/manager.go", []string{"example.com/m/a/manager.go"}},
		{"manager.go", []string{"example.com/m/a/manager.go", "example.com/m/b/manager.go"}},
	}
	for _, tc := range tests {
		if got := match(files, tc.suffix); !slices.Equal(got, tc.want) {
			t.Errorf("match(%q) = %q, want %q", tc.suffix, got, tc.want)
		}
	}
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFindSource(t *testing.T) {
	root := t.TempDir()
	vendored := writeFile(t, root, "vendor/example.com/dep/d.go", "")
	writeFile(t, root, "dep/d.go", "")
	pkg := writeFile(t, root, "pkg/p.go", "")
	top := writeFile(t, root, "top.go", "")
	// A directory isn't a source file.
	if err := os.MkdirAll(filepath.Join(root, "vendor/example.com/m/pkg/p.go"), 0o755); err != nil {
		t.Fatal(err)
	}
	tests := []struct{ path, want string }{
		// vendor/ comes first, even when the tree has a copy.
		{"example.com/dep/d.go", vendored},
		{"example.com/m/pkg/p.go", pkg},
		{"example.com/m/top.go", top},
		{"example.com/m/v2/missing.go", ""},
	}
	for _, tc := range tests {
		if got := findSource(root, tc.path); got != tc.want {
			t.Errorf("findSource(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestAnnotateLastLine(t *testing.T) {
	want := "# p (s)\n" +
		"                 1  a\n" +
		"                 2  b\n"
	for _, content := range []string{"a\nb\n", "a\nb"} {
		var out strings.Builder
		if err := annotate("p", "s", []byte(content), nil, &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Errorf("annotate(%q):\n%s\nwant:\n%s", content, out.String(), want)
		}
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	profile := writeFile(t, dir, "coverage.txt", "mode: count\n"+
		"example.com/m/pkg/p.go:3.13,4.30 2 3\n"+
		"example.com/m/pkg/p.go:4.30,4.45 1 8\n"+
		"example.com/m/pkg/p.go:5.2,6.1 1 0\n"+
		"example.com/m/other/p.go:1.1,1.2 1 1\n")
	sourcePath := writeFile(t, dir, "src/pkg/p.go", "package pkg\n"+
		"\n"+
		"func f() {\n"+
		"\tg(func() { h() }) // literal\n"+
		"\treturn\n"+
		"}\n")

	root := dir + "/src"
	var out strings.Builder
	if err := run(profile, "pkg/p.go", root, &out); err != nil {
		t.Fatal(err)
	}
	want := "# example.com/m/pkg/p.go (" + sourcePath + ")\n" +
		"                 1  package pkg\n" +
		"                 2  \n" +
		"         3       3  func f() {\n" +
		"         8*      4  \tg(func() { h() }) // literal\n" +
		"         0       5  \treturn\n" +
		"                 6  }\n"
	if out.String() != want {
		t.Errorf("run output:\n%s\nwant:\n%s", out.String(), want)
	}

	errTests := []struct{ suffix, root, want string }{
		{"q.go", root, "no file in " + profile + " ends with 'q.go'"},
		{"p.go", root, "'p.go' matches several files; give a longer suffix:\n" +
			"example.com/m/other/p.go\nexample.com/m/pkg/p.go"},
		// The source is under src/, not dir.
		{"pkg/p.go", dir, "source for example.com/m/pkg/p.go not found under " + dir},
	}
	for _, tc := range errTests {
		err := run(profile, tc.suffix, tc.root, &out)
		if err == nil || err.Error() != tc.want {
			t.Errorf("run(%q, %q) error = %v, want %q", tc.suffix, tc.root, err, tc.want)
		}
	}
}
