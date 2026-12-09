package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func TestNames(t *testing.T) {
	tests := []struct {
		in              []byte
		normalized, raw string
	}{
		{[]byte("open-chan-bucket"), "open-chan-bucket", "open-chan-bucket"},
		{[]byte{0x02, 0xab, 0x00}, "<3B>", "0x02ab00"},
		{[]byte("a/b"), "<3B>", "0x612f62"},
		{[]byte("0x12"), "0x12", "0x30783132"},
		{[]byte(" ~"), " ~", " ~"},
		{[]byte{0x7f}, "<1B>", "0x7f"},
		{nil, "<0B>", "0x"},
	}
	for _, tc := range tests {
		if got := normalizeName(tc.in); got != tc.normalized {
			t.Errorf("normalizeName(%q) = %q, want %q", tc.in, got, tc.normalized)
		}
		if got := rawName(tc.in); got != tc.raw {
			t.Errorf("rawName(%q) = %q, want %q", tc.in, got, tc.raw)
		}
		if got, err := parseName(tc.raw); err != nil || !bytes.Equal(got, tc.in) {
			t.Errorf("parseName(%q) = %q, %v, want %q", tc.raw, got, err, tc.in)
		}
	}
}

// An entry is a key and value in the bucket at path. An empty key creates
// just the bucket.
type entry struct {
	path       []string
	key, value string
}

// writeDB creates a bbolt database at file, in a new directory if needed,
// with the given entries.
func writeDB(t *testing.T, file string, entries ...entry) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(file, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, e := range entries {
			b, err := tx.CreateBucketIfNotExists([]byte(e.path[0]))
			for _, n := range e.path[1:] {
				if err != nil {
					return err
				}
				b, err = b.CreateBucketIfNotExists([]byte(n))
			}
			if err != nil {
				return err
			}
			if e.key != "" {
				if err := b.Put([]byte(e.key), []byte(e.value)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSummarize(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "baseline", "db")
	writeDB(t, filepath.Join(base, "channel.db"),
		entry{[]string{"open-chan", "\x02\xab"}, "k", "vv"},
		entry{[]string{"stable"}, "a", "1"})
	// Input a has one more channel, and a file without the .db extension.
	a := filepath.Join(dir, "inputs", "a", "db")
	writeDB(t, filepath.Join(a, "channel.db"),
		entry{[]string{"open-chan", "\x02\xcd"}, "k", "vv"},
		entry{[]string{"open-chan", "\x03\xef"}, "k", "vvvv"},
		entry{[]string{"stable"}, "a", "1"})
	writeDB(t, filepath.Join(a, "sphinx"), entry{[]string{"replay"}, "x", "abc"})
	// Input b's channel has another name, and stable lost its key. Its
	// sphinx entry ties with a's, so a, the first, is the max_input.
	b := filepath.Join(dir, "inputs", "b", "db")
	writeDB(t, filepath.Join(b, "channel.db"),
		entry{[]string{"open-chan", "\x03\x00"}, "k", "vv"},
		entry{[]string{"stable"}, "", ""})
	writeDB(t, filepath.Join(b, "sphinx"), entry{[]string{"replay"}, "y", "def"})
	// Input c's replay saved no databases.
	c := filepath.Join(dir, "inputs", "c", "db")
	if err := os.MkdirAll(c, 0o755); err != nil {
		t.Fatal(err)
	}

	var out strings.Builder
	// Inputs are sorted by name in the output, and a trailing '/' doesn't
	// change an input's name.
	if err := summarize([]string{"-baseline", base, b, c, a + "/"}, &out); err != nil {
		t.Fatal(err)
	}
	want := "db\tbucket_path\tmetric\tbaseline\tmin\tmedian\tmax\tinputs_above\tinputs_below\tmax_input\n" +
		"channel.db\topen-chan/<2B>\tbuckets\t1\t1\t1\t2\t1\t0\ta\n" +
		"channel.db\topen-chan/<2B>\tkeys\t1\t1\t1\t2\t1\t0\ta\n" +
		"channel.db\topen-chan/<2B>\tvalue_bytes\t2\t2\t2\t6\t1\t0\ta\n" +
		"channel.db\tstable\tkeys\t1\t0\t0\t1\t0\t1\ta\n" +
		"channel.db\tstable\tvalue_bytes\t1\t0\t0\t1\t0\t1\ta\n" +
		"sphinx\treplay\tbuckets\t0\t1\t1\t1\t2\t0\ta\n" +
		"sphinx\treplay\tkeys\t0\t1\t1\t1\t2\t0\ta\n" +
		"sphinx\treplay\tvalue_bytes\t0\t3\t3\t3\t2\t0\ta\n"
	if out.String() != want {
		t.Errorf("summarize output:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestSummarizeErrors(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "baseline", "db")
	writeDB(t, filepath.Join(base, "channel.db"), entry{[]string{"b"}, "k", "v"})
	empty := filepath.Join(dir, "inputs", "empty", "db")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(dir, "inputs", "unknown", "db")
	writeDB(t, filepath.Join(unknown, "channel.db"), entry{[]string{"b"}, "k", "v"})
	if err := os.WriteFile(filepath.Join(unknown, "notes.txt"), []byte("hello, not a database"), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		args []string
		want string
	}{
		{[]string{base}, "usage"},
		{[]string{"-baseline", base}, "usage"},
		{[]string{"-baseline", empty, base}, "empty/db: no files"},
		{[]string{"-baseline", base, empty}, "no inputs"},
		{[]string{"-baseline", base, unknown}, `unknown/db/notes.txt: unknown database format (starts with "hello, not a dat")`},
		{[]string{"-baseline", base, filepath.Join(dir, "missing")}, "no such file"},
	}
	for _, tc := range tests {
		var out strings.Builder
		err := summarize(tc.args, &out)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("summarize(%q) error = %v, want %q", tc.args, err, tc.want)
		}
	}
}

// TestWalkCopiesPaths checks that each visit gets its own copy of the path, so
// that a visitor can keep it. Without copies, visiting e would overwrite the
// last name in d's path (a/b/c/d would read a/b/c/e), and names would point
// into the database's memory, which is unmapped once walk returns.
func TestWalkCopiesPaths(t *testing.T) {
	file := filepath.Join(t.TempDir(), "channel.db")
	writeDB(t, file,
		entry{[]string{"a", "b", "c", "d"}, "", ""},
		entry{[]string{"a", "b", "c", "e"}, "", ""})
	var paths [][][]byte
	err := walk(file, func(path [][]byte, _, _ int64) { paths = append(paths, path) })
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range paths {
		got = append(got, formatPath(p, rawName))
	}
	want := []string{"a", "a/b", "a/b/c", "a/b/c/d", "a/b/c/e"}
	if !slices.Equal(got, want) {
		t.Errorf("walk paths = %q, want %q", got, want)
	}
}

func TestTree(t *testing.T) {
	file := filepath.Join(t.TempDir(), "channel.db")
	writeDB(t, file,
		entry{[]string{"open-chan", "\x02\xab", "0x1"}, "k", "vvv"},
		entry{[]string{"open-chan"}, "count", "1"})

	var out strings.Builder
	if err := tree([]string{file}, &out); err != nil {
		t.Fatal(err)
	}
	want := "bucket_path\tkeys\tvalue_bytes\n" +
		"open-chan\t1\t1\n" +
		"open-chan/0x02ab\t0\t0\n" +
		"open-chan/0x02ab/0x307831\t1\t3\n"
	if out.String() != want {
		t.Errorf("tree output:\n%s\nwant:\n%s", out.String(), want)
	}

	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	errTests := []struct {
		args []string
		want string
	}{
		{nil, "usage"},
		{[]string{file, file}, "usage"},
		{[]string{empty}, `empty: unknown database format (starts with "")`},
	}
	for _, tc := range errTests {
		out.Reset()
		err := tree(tc.args, &out)
		if err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() != 0 {
			t.Errorf("tree(%q) = %v with output %q, want %q", tc.args, err, out.String(), tc.want)
		}
	}
}

func TestDump(t *testing.T) {
	file := filepath.Join(t.TempDir(), "channel.db")
	writeDB(t, file,
		entry{[]string{"top"}, "", ""},
		entry{[]string{"\x00\x01", "sub"}, "", ""},
		entry{[]string{"\x00\x01"}, "k", "\xff\x00"})

	tests := []struct {
		args []string
		want string
	}{
		{nil, "0x0001\tbucket\t\ntop\tbucket\t\n"},
		{[]string{"0x0001"}, "k\t2\tff00\nsub\tbucket\t\n"},
		{[]string{"0x0001", "sub"}, ""},
	}
	for _, tc := range tests {
		var out strings.Builder
		if err := dump(append([]string{file}, tc.args...), &out); err != nil {
			t.Errorf("dump(%q): %v", tc.args, err)
			continue
		}
		want := "key\tvalue_len\tvalue_hex\n" + tc.want
		if out.String() != want {
			t.Errorf("dump(%q) output:\n%s\nwant:\n%s", tc.args, out.String(), want)
		}
	}

	notDB := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(notDB, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	errTests := []struct {
		args []string
		want string
	}{
		{nil, "usage"},
		{[]string{notDB}, "notes.txt: not a bbolt database"},
		{[]string{file, "0xzz"}, `bucket name "0xzz"`},
		{[]string{file, "missing"}, "bucket missing not found"},
		{[]string{file, "missing", "sub"}, "bucket missing/sub not found"},
		{[]string{file, "0x0001", "k"}, "bucket 0x0001/k not found"},
	}
	for _, tc := range errTests {
		var out strings.Builder
		err := dump(tc.args, &out)
		if err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() != 0 {
			t.Errorf("dump(%q) = %v with output %q, want %q", tc.args, err, out.String(), tc.want)
		}
	}
}
