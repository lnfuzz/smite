// annotate prints a source file annotated with hit counts from a coverage
// profile. Usage instructions are printed by -h.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const usage = `usage: annotate <profile> <file suffix> <source root>

Print a source file annotated with hit counts from a coverage profile.

The profile's first line selects its format:
  "mode: ...":  Go, from "go tool covdata textfmt"

<file suffix> selects one file of the profile by the end of its path, e.g.
discovery/gossiper.go. The source is looked up in <source root>/vendor/<path>
first, then at <source root>/<path> with leading components dropped
(github.com/lightningnetwork/lnd/discovery/... becomes discovery/...).
vendor/ has the versions of the target's dependencies that were built, which
can differ from copies elsewhere in the source tree.

Each line shows the highest count among the coverage blocks on it, followed by
'*' when counts differ.
`

// A block is a range of source lines that ran count times.
type block struct {
	first, last int // inclusive
	count       int
}

// parse reads a coverage profile into the blocks of each file, keyed by the
// file's path in the profile (for Go, an import path). It chooses the parser by
// the profile's first bytes. Parsers get the whole profile, since some formats
// aren't line-based (e.g. JaCoCo's XML has no newlines).
func parse(r io.Reader) (map[string][]block, error) {
	br := bufio.NewReader(r)
	head, err := br.Peek(64)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	switch {
	case bytes.HasPrefix(head, []byte("mode:")):
		return parseGo(br)
	}
	first, _, _ := bytes.Cut(head, []byte("\n"))
	return nil, fmt.Errorf("unknown format (starts with %q)", first)
}

// parseGo parses the blocks of a Go profile. Each line is one block:
//
//	<path>:<start line>.<start col>,<end line>.<end col> <statements> <count>
//
// Example: github.com/x/y/file.go:12.34,15.2 3 7.
func parseGo(r io.Reader) (map[string][]block, error) {
	sc := bufio.NewScanner(r)
	sc.Scan() // the mode line
	files := make(map[string][]block)
	for n := 2; sc.Scan(); n++ {
		line := sc.Text()
		path, pos, _ := strings.Cut(line, ":")
		var startLine, startCol, endLine, endCol, stmts, count int
		_, err := fmt.Sscanf(pos, "%d.%d,%d.%d %d %d",
			&startLine, &startCol, &endLine, &endCol, &stmts, &count)
		if err != nil {
			return nil, fmt.Errorf("line %d: malformed block: %s", n, line)
		}
		// The end is exclusive, so a block ending at column 1 stops on
		// the line before.
		last := endLine
		if endCol <= 1 {
			last--
		}
		files[path] = append(files[path], block{startLine, last, count})
	}
	return files, sc.Err()
}

// lineCount is the highest and lowest count among the blocks on a line.
type lineCount struct {
	hi, lo int
}

func lineCounts(blocks []block) map[int]lineCount {
	counts := make(map[int]lineCount)
	for _, b := range blocks {
		for l := b.first; l <= b.last; l++ {
			c, ok := counts[l]
			if !ok {
				c = lineCount{b.count, b.count}
			}
			counts[l] = lineCount{max(c.hi, b.count), min(c.lo, b.count)}
		}
	}
	return counts
}

// match returns the paths that are suffix or end with "/"+suffix, sorted.
func match(files map[string][]block, suffix string) []string {
	var matches []string
	for path := range files {
		if path == suffix || strings.HasSuffix(path, "/"+suffix) {
			matches = append(matches, path)
		}
	}
	slices.Sort(matches)
	return matches
}

func isFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// findSource returns the sourcePath for path. root/vendor/path is returned if
// it exists, otherwise root/path with as few leading components dropped as
// necessary, or "" if neither exists.
func findSource(root, path string) string {
	if p := filepath.Join(root, "vendor", path); isFile(p) {
		return p
	}
	for rel := path; ; {
		if p := filepath.Join(root, rel); isFile(p) {
			return p
		}
		i := strings.IndexByte(rel, '/')
		if i < 0 {
			return ""
		}
		rel = rel[i+1:]
	}
}

// annotate writes content, the source of path read from sourcePath, with
// the counts of its lines.
func annotate(path, sourcePath string, content []byte, counts map[int]lineCount, out io.Writer) error {
	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "# %s (%s)\n", path, sourcePath)
	n := 0
	for line := range bytes.Lines(content) {
		n++
		line = bytes.TrimSuffix(line, []byte("\n"))
		c, ok := counts[n]
		switch {
		case !ok:
			fmt.Fprintf(w, "%10s  %6d  %s\n", "", n, line)
		case c.hi != c.lo:
			fmt.Fprintf(w, "%10d* %6d  %s\n", c.hi, n, line)
		default:
			fmt.Fprintf(w, "%10d  %6d  %s\n", c.hi, n, line)
		}
	}
	return w.Flush()
}

func run(profile, suffix, root string, out io.Writer) error {
	f, err := os.Open(profile)
	if err != nil {
		return err
	}
	defer f.Close()
	files, err := parse(f)
	if err != nil {
		return fmt.Errorf("%s: %w", profile, err)
	}

	matches := match(files, suffix)
	switch len(matches) {
	case 0:
		return fmt.Errorf("no file in %s ends with '%s'", profile, suffix)
	case 1:
	default:
		return fmt.Errorf("'%s' matches several files; give a longer suffix:\n%s",
			suffix, strings.Join(matches, "\n"))
	}
	path := matches[0]

	sourcePath := findSource(root, path)
	if sourcePath == "" {
		return fmt.Errorf("source for %s not found under %s", path, root)
	}
	content, err := os.ReadFile(sourcePath)
	if err != nil {
		return err
	}
	return annotate(path, sourcePath, content, lineCounts(files[path]), out)
}

func main() {
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	if flag.NArg() != 3 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(flag.Arg(0), flag.Arg(1), flag.Arg(2), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "annotate:", err)
		os.Exit(1)
	}
}
