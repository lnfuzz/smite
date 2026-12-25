// dbsummary summarizes and inspects the databases saved by replays of fuzz
// inputs. Usage instructions are printed by -h.
package main

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	bolt "go.etcd.io/bbolt"
)

const usage = `usage:
  dbsummary summarize -baseline <dir> <dir>...
  dbsummary tree <file>
  dbsummary dump <file> [bucket...]

Summarize and inspect the databases saved by replays of fuzz inputs. Only bbolt
databases are supported for now.

summarize compares the databases of many inputs with the baseline's:

  1. Each <dir> holds the database files of one input. Input names are taken
     from <dir>'s parent directory, so inputs/<name>/db yields <name>. A <dir>
     with no files is skipped.
  2. Bucket names are normalized (see Names below) so that per-node and
     per-channel buckets line up across inputs.
  3. Each bucket path in each file gets three metrics:
       - buckets: the number of buckets with this path
       - keys: the number of keys directly inside those buckets
       - value_bytes: the total size of those keys' values
  4. Each metric that differs from the baseline's in at least one input
     becomes a TSV row with the baseline's value, the inputs' min, median and
     max, the number of inputs above and below the baseline, and the input
     with the max.

tree lists every bucket of a database with its path, number of keys and value
bytes.

dump lists the keys and values of a bucket, or the top-level buckets if none is
given.

Names:

  - A bucket's path is its name and the names of the buckets above it, joined
    by '/' (e.g., open-chan-bucket/<33B>).
  - Printable ASCII names without '/' are shown as is.
  - summarize shows other names as <NB>, where N is the length in bytes.
  - tree and dump show other names, and names starting with 0x, as 0x<hex>.
    dump takes bucket names in the same form, so it can open any bucket that
    tree lists. (Note that the bbolt CLI can't open buckets whose names contain
    NUL bytes.)
`

// errUsage reports wrong arguments.
var errUsage = errors.New("usage")

// errNoFiles reports an empty directory.
var errNoFiles = errors.New("no files")

func printUsage() {
	fmt.Fprint(os.Stderr, usage)
}

// newFlagSet returns a subcommand's flag set, which prints the usage for -h or
// a bad flag.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Usage = printUsage
	return fs
}

// isPrintable reports whether a bucket name or key can be shown as is: it's
// printable ASCII without '/', which separates the names in a path.
func isPrintable(name []byte) bool {
	if len(name) == 0 {
		return false
	}
	for _, b := range name {
		if b < 0x20 || b > 0x7e || b == '/' {
			return false
		}
	}
	return true
}

// normalizeName returns the name used to match buckets across inputs.
//
// There's two kinds of bucket names:
//   - fixed words, like open-chan-bucket;
//   - binary IDs, like a node's public key or a channel's outpoint, which
//     differ on every replay because the target's keys and transactions are
//     random.
//
// normalizeName only normalizes the second kind. For example, LND keeps each
// channel in the bucket
// open-chan-bucket/<node key>/<chain hash>/<channel outpoint>. normalizeName
// leaves open-chan-bucket as is but normalizes the binary ID names for each
// nested bucket: open-chan-bucket/<33B>/<32B>/<36B>.
func normalizeName(name []byte) string {
	if isPrintable(name) {
		return string(name)
	}
	return fmt.Sprintf("<%dB>", len(name))
}

// rawName returns a name that identifies one bucket or key exactly.
func rawName(name []byte) string {
	if isPrintable(name) && !strings.HasPrefix(string(name), "0x") {
		return string(name)
	}
	return "0x" + hex.EncodeToString(name)
}

// parseName is the inverse of rawName.
func parseName(s string) ([]byte, error) {
	if strings.HasPrefix(s, "0x") {
		return hex.DecodeString(s[2:])
	}
	return []byte(s), nil
}

// formatPath turns a bucket path into one string: it formats each name with
// formatName and joins them with '/'. For example, one channel's bucket is
// open-chan-bucket/<33B>/<32B>/<36B> with normalizeName, and
// open-chan-bucket/0x02.../0x06.../0x55... with rawName.
func formatPath(path [][]byte, formatName func([]byte) string) string {
	parts := make([]string, len(path))
	for i, name := range path {
		parts[i] = formatName(name)
	}
	return strings.Join(parts, "/")
}

// A visitFunc is called for each bucket of a database with its path (the
// bucket names from the top level down to it) and the number of keys and value
// bytes directly inside it.
type visitFunc func(path [][]byte, keys, bytes int64)

// readHead returns the first bytes of a file, enough to tell its format.
func readHead(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 64))
}

// walk calls visit for every bucket of the database in file. It chooses the
// store's reader by the file's first bytes.
func walk(file string, visit visitFunc) error {
	head, err := readHead(file)
	if err != nil {
		return err
	}
	switch {
	case isBbolt(head):
		err = walkBbolt(file, visit)
	default:
		err = fmt.Errorf("unknown database format (starts with %q)", head[:min(len(head), 16)])
	}
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}

// bboltMagic marks a bbolt file's meta pages. bbolt writes it in the host's
// byte order, after a 16-byte page header, and only opens files whose magic
// matches in the host's byte order.
const bboltMagic = 0xED0CDAED

func isBbolt(head []byte) bool {
	return len(head) >= 20 && binary.NativeEndian.Uint32(head[16:20]) == bboltMagic
}

func walkBbolt(file string, visit visitFunc) error {
	db, err := bolt.Open(file, 0o400, &bolt.Options{ReadOnly: true})
	if err != nil {
		return err
	}
	defer db.Close()
	return db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			return walkBboltBucket(b, [][]byte{slices.Clone(name)}, visit)
		})
	})
}

// walkBboltBucket calls visit for bucket b, at path, and for every bucket
// nested in it. Each bucket gets a new path, with its name copied out of
// bbolt's memory, which is only valid during the transaction, so that visit
// may keep it.
func walkBboltBucket(b *bolt.Bucket, path [][]byte, visit visitFunc) error {
	var keys, bytes int64
	err := b.ForEach(func(_, v []byte) error {
		if v != nil { // nil for nested buckets
			keys++
			bytes += int64(len(v))
		}
		return nil
	})
	if err != nil {
		return err
	}
	visit(path, keys, bytes)
	return b.ForEachBucket(func(name []byte) error {
		childPath := append(slices.Clone(path), slices.Clone(name))
		return walkBboltBucket(b.Bucket(name), childPath, visit)
	})
}

// A bucketID is a normalized bucket path in one database file: a summary
// row's db and bucket_path.
type bucketID struct {
	db, path string
}

// counts holds the metrics of one bucketID in one input.
type counts struct {
	buckets, keys, bytes int64
}

var metrics = []struct {
	name string
	get  func(counts) int64
}{
	{"buckets", func(c counts) int64 { return c.buckets }},
	{"keys", func(c counts) int64 { return c.keys }},
	{"value_bytes", func(c counts) int64 { return c.bytes }},
}

// summarizeDir returns the counts of each bucketID in the files in dir.
// Buckets with the same bucketID (e.g., channel buckets) are merged.
func summarizeDir(dir string) (map[bucketID]counts, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s: %w", dir, errNoFiles)
	}
	result := make(map[bucketID]counts)
	for _, e := range entries {
		err := walk(filepath.Join(dir, e.Name()), func(path [][]byte, keys, bytes int64) {
			id := bucketID{e.Name(), formatPath(path, normalizeName)}
			c := result[id]
			c.buckets++
			c.keys += keys
			c.bytes += bytes
			result[id] = c
		})
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

func summarize(args []string, out io.Writer) error {
	fs := newFlagSet("summarize")
	baselineDir := fs.String("baseline", "", "")
	fs.Parse(args)
	if *baselineDir == "" || fs.NArg() == 0 {
		return errUsage
	}

	baseline, err := summarizeDir(*baselineDir)
	if err != nil {
		return err
	}

	type input struct {
		name      string
		perBucket map[bucketID]counts
	}
	var inputs []input
	seen := make(map[bucketID]bool)
	for id := range baseline {
		seen[id] = true
	}
	for _, dir := range fs.Args() {
		name := filepath.Base(filepath.Dir(filepath.Clean(dir)))
		perBucket, err := summarizeDir(dir)
		if errors.Is(err, errNoFiles) {
			fmt.Fprintf(os.Stderr, "dbsummary: skipping %s: %v\n", name, err)
			continue
		}
		if err != nil {
			return err
		}
		inputs = append(inputs, input{name, perBucket})
		for id := range perBucket {
			seen[id] = true
		}
	}
	if len(inputs) == 0 {
		return errors.New("no inputs")
	}
	// Rows are sorted by db and bucket_path. Inputs are sorted by name so
	// that a tie for max_input goes to the first by name, regardless of
	// argument order.
	ids := slices.SortedFunc(maps.Keys(seen), func(a, b bucketID) int {
		return cmp.Or(cmp.Compare(a.db, b.db), cmp.Compare(a.path, b.path))
	})
	slices.SortFunc(inputs, func(a, b input) int { return cmp.Compare(a.name, b.name) })

	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "db\tbucket_path\tmetric\tbaseline\tmin\tmedian\tmax\tinputs_above\tinputs_below\tmax_input\n")
	values := make([]int64, len(inputs))
	for _, id := range ids {
		for _, m := range metrics {
			base := m.get(baseline[id])
			var above, below int
			maxIdx := 0
			for i, in := range inputs {
				v := m.get(in.perBucket[id])
				values[i] = v
				if v > base {
					above++
				} else if v < base {
					below++
				}
				if v > values[maxIdx] {
					maxIdx = i
				}
			}
			if above == 0 && below == 0 {
				continue
			}
			// Sorted values give the min, the (lower) median and the max.
			s := slices.Sorted(slices.Values(values))
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%s\n", id.db, id.path, m.name,
				base, s[0], s[(len(s)-1)/2], s[len(s)-1], above, below, inputs[maxIdx].name)
		}
	}
	return w.Flush()
}

func tree(args []string, out io.Writer) error {
	fs := newFlagSet("tree")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errUsage
	}
	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "bucket_path\tkeys\tvalue_bytes\n")
	err := walk(fs.Arg(0), func(path [][]byte, keys, bytes int64) {
		fmt.Fprintf(w, "%s\t%d\t%d\n", formatPath(path, rawName), keys, bytes)
	})
	if err != nil {
		return err
	}
	return w.Flush()
}

func dump(args []string, out io.Writer) error {
	fs := newFlagSet("dump")
	fs.Parse(args)
	if fs.NArg() < 1 {
		return errUsage
	}
	file := fs.Arg(0)
	var path [][]byte
	for _, a := range fs.Args()[1:] {
		name, err := parseName(a)
		if err != nil {
			return fmt.Errorf("bucket name %q: %w", a, err)
		}
		path = append(path, name)
	}

	head, err := readHead(file)
	if err != nil {
		return err
	}
	if !isBbolt(head) {
		return fmt.Errorf("%s: not a bbolt database", file)
	}
	db, err := bolt.Open(file, 0o400, &bolt.Options{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	defer db.Close()

	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "key\tvalue_len\tvalue_hex\n")
	err = db.View(func(tx *bolt.Tx) error {
		c := tx.Cursor() // the top-level buckets
		if len(path) > 0 {
			b := tx.Bucket(path[0])
			for i := 1; b != nil && i < len(path); i++ {
				b = b.Bucket(path[i])
			}
			if b == nil {
				return fmt.Errorf("%s: bucket %s not found", file, formatPath(path, rawName))
			}
			c = b.Cursor()
		}
		for k, v := c.First(); k != nil; k, v = c.Next() {
			if v == nil { // a nested bucket
				fmt.Fprintf(w, "%s\tbucket\t\n", rawName(k))
			} else {
				fmt.Fprintf(w, "%s\t%d\t%x\n", rawName(k), len(v), v)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return w.Flush()
}

func main() {
	flag.Usage = printUsage
	flag.Parse()
	var err error
	args := flag.Args()
	switch flag.Arg(0) {
	case "summarize":
		err = summarize(args[1:], os.Stdout)
	case "tree":
		err = tree(args[1:], os.Stdout)
	case "dump":
		err = dump(args[1:], os.Stdout)
	default:
		err = errUsage
	}
	if errors.Is(err, errUsage) {
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dbsummary:", err)
		os.Exit(1)
	}
}
