package main

// Test vectors for the firmware sign-payload parser (firmware/components/gno_tx).
//
//	-gen F     writes payloads made with the official std.GetSignaturePayloadLegacy:
//	             P <hex>  valid MsgSend / MsgCall / MsgRun / MsgAddPackage payloads the parser
//	                      must accept
//	             X <hex>  payloads gno can produce that EgeKey must reject (other message
//	                      types, two messages, escaped text, other denominations, the current
//	                      fee rendering, over-long payloads, ...)
//	             M <hex>  random mutations of P payloads: either outcome is allowed
//	-check F -results R  reads the C test's answer per line ("A <fields>" or "R <error>")
//	           and requires: every P accepted, every X rejected, and for every accepted
//	           payload the fields the device would display rebuild, through gno, the exact
//	           payload bytes. That last rule is what makes the screen trustworthy. For MsgRun /
//	           MsgAddPackage the device shows file names, sizes and the package hash instead of
//	           the code: the file bodies come from decoding the payload here, and the sizes and
//	           hashes the C parser computed must match them.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/gnolang/gno/gno.land/pkg/sdk/vm"
	gno "github.com/gnolang/gno/gnovm/pkg/gnolang"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/sdk/bank"
	"github.com/gnolang/gno/tm2/pkg/std"
)

const (
	maxPayload  = 98304 // GNO_TX_MAX_PAYLOAD
	maxPkgBytes = 65536 // GNO_TX_MAX_PKG_BYTES
)

func cmdVectors(args []string) error {
	fs := flag.NewFlagSet("vectors", flag.ExitOnError)
	gen := fs.String("gen", "", "write vectors to this file")
	check := fs.String("check", "", "vector file to check")
	results := fs.String("results", "", "C test results for -check")
	n := fs.Int("n", 400, "number of valid payloads")
	seed := fs.Uint64("seed", 1, "random seed")
	fs.Parse(args)
	switch {
	case *gen != "":
		return genVectors(*gen, *n, *seed)
	case *check != "" && *results != "":
		return checkVectors(*check, *results)
	}
	return fmt.Errorf("vectors: give -gen F or -check F -results R")
}

type vgen struct{ r *rand.Rand }

const plainChars = " !#$%'()*+,-./0123456789:;=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~"

func (g vgen) text(max int) string {
	n := g.r.IntN(max + 1)
	if g.r.IntN(4) == 0 {
		n = max
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = plainChars[g.r.IntN(len(plainChars))]
	}
	return string(b)
}

func (g vgen) u64() uint64 {
	switch g.r.IntN(4) {
	case 0:
		return uint64(g.r.IntN(3))
	case 1:
		return ^uint64(0) - uint64(g.r.IntN(3))
	}
	return g.r.Uint64() >> g.r.IntN(64)
}

func (g vgen) amount() int64 {
	if g.r.IntN(5) == 0 {
		return int64(^uint64(0)>>1) - int64(g.r.IntN(3))
	}
	return 1 + g.r.Int64N(int64(1)<<g.r.IntN(62))
}

func (g vgen) addr() crypto.Address {
	var a crypto.Address
	for i := range a {
		a[i] = byte(g.r.IntN(256))
	}
	return a
}

func (g vgen) coins() std.Coins {
	if g.r.IntN(2) == 0 {
		return std.Coins{}
	}
	return std.Coins{std.NewCoin("ugnot", g.amount())}
}

func (g vgen) pkgPath() string {
	paths := []string{"gno.land/r/nym-emresensoy013/egekey", "gno.land/r/demo/boards", "gno.land/r/sys/users",
		"gno.land/r/a_b/c.d/e-f", "gno.land/r/x"}
	return paths[g.r.IntN(len(paths))]
}

func (g vgen) doc() std.SignDoc {
	chains := []string{"onyx-1", "dev", "gnoland-1", "test5", "a"}
	d := std.SignDoc{
		ChainID:       chains[g.r.IntN(len(chains))],
		AccountNumber: g.u64(),
		Sequence:      g.u64(),
		Fee:           std.NewFee(int64(g.u64()>>1), std.NewCoin("ugnot", g.amount())),
		Memo:          g.text(64),
	}
	if g.r.IntN(5) == 0 {
		d.Memo = g.text(256)
	}
	switch g.r.IntN(6) {
	case 0, 1:
		d.Msgs = []std.Msg{bank.MsgSend{FromAddress: g.addr(), ToAddress: g.addr(), Amount: std.Coins{std.NewCoin("ugnot", g.amount())}}}
	case 2:
		run := vm.MsgRun{Caller: g.addr(), Send: g.coins(), MaxDeposit: g.coins(), MaxSend: g.coins(),
			Package: &std.MemPackage{Name: "main", Files: g.files(), Type: g.pkgType()}}
		d.Msgs = []std.Msg{run}
	case 3:
		paths := []string{"gno.land/r/nym-emresensoy013/egekey", "gno.land/p/demo/avl", "gno.land/r/x", "gno.land/p/a_b/c-d"}
		names := []string{"egekey", "avl", "x", "a1_b"}
		d.Msgs = []std.Msg{vm.MsgAddPackage{Creator: g.addr(), Send: g.coins(), MaxDeposit: g.coins(),
			Package: &std.MemPackage{Name: names[g.r.IntN(len(names))], Path: paths[g.r.IntN(len(paths))], Files: g.files(),
				Type: g.pkgType()}}}
	default:
		var args []string
		for range g.r.IntN(9) {
			args = append(args, g.text(40))
		}
		funcs := []string{"Register", "Revoke", "F", "_x9", "SetStatus"}
		d.Msgs = []std.Msg{vm.MsgCall{Caller: g.addr(), Send: g.coins(), MaxDeposit: g.coins(),
			PkgPath: g.pkgPath(), Func: funcs[g.r.IntN(len(funcs))], Args: args}}
	}
	return d
}

// Pieces of file text: everything Go's encoding/json escapes, multi-byte UTF-8 (including
// U+2028/U+2029 and a real U+FFFD) and ordinary source code.
var bodyPieces = []string{"package main\n", "func main() {\n\tprintln(\"hi\")\n}\n", "\r\n", "\b", "\f", "\x00",
	"\x01", "\x1f", "\x7f", "<", ">", "&", `"`, `\`, "é", "日本", "😀", "\u2028", "\u2029", "\ufffd", " ", "a",
	"// comment\n", "x := 1 << 2 && y > 3\n", "\t\t"}

func (g vgen) body() string {
	var b strings.Builder
	n := g.r.IntN(40)
	if g.r.IntN(10) == 0 {
		n = g.r.IntN(800)
	}
	for range n {
		b.WriteString(bodyPieces[g.r.IntN(len(bodyPieces))])
	}
	return b.String()
}

// The package types gnokey's reader sets (or none).
func (g vgen) pkgType() any {
	switch g.r.IntN(4) {
	case 0:
		return gno.MPUserAll
	case 1:
		return gno.MPUserProd
	case 2:
		return gno.MPUserTest
	}
	return nil
}

func (g vgen) files() []*std.MemFile {
	names := []string{"main.gno", "a.gno", "z_test.gno", "gnomod.toml", "README", "LICENSE", "x-y_1.gno", "A.gno",
		"b.c.gno", "Z.gno"}
	g.r.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
	var fs []*std.MemFile
	for i := range 1 + g.r.IntN(5) {
		fs = append(fs, &std.MemFile{Name: names[i], Body: g.body()})
	}
	return fs
}

func legacy(d std.SignDoc) []byte {
	p, err := std.GetSignaturePayloadLegacy(d)
	if err != nil {
		panic(err)
	}
	return p
}

// mustReject returns payloads gno can produce that are outside what EgeKey signs.
func (g vgen) mustReject() [][]byte {
	var out [][]byte
	base := func() std.SignDoc {
		return std.SignDoc{ChainID: "onyx-1", AccountNumber: 8834, Sequence: 1,
			Fee: std.NewFee(2000000, std.NewCoin("ugnot", 2000)), Memo: "m"}
	}
	from, to := g.addr(), g.addr()
	send := bank.MsgSend{FromAddress: from, ToAddress: to, Amount: std.Coins{std.NewCoin("ugnot", 5)}}
	call := vm.MsgCall{Caller: from, PkgPath: "gno.land/r/x", Func: "F"}
	add := func(d std.SignDoc) { out = append(out, legacy(d)) }

	for _, bad := range []string{`"`, `\`, "<", ">", "&", "\n", "\t", "\x7f", "\x00", "é", " ", "\x1f"} {
		d := base()
		d.Msgs = []std.Msg{send}
		d.Memo = "a" + bad + "b"
		add(d)
		d = base()
		c := call
		c.Args = []string{"ok", bad}
		d.Msgs = []std.Msg{c}
		add(d)
	}
	// Other denominations, several coins, zero amounts.
	for _, coins := range []std.Coins{
		{std.NewCoin("foo", 5)},
		{std.NewCoin("ugnot", 5), std.NewCoin("zzz", 1)},
		{},
	} {
		d := base()
		s := send
		s.Amount = coins
		d.Msgs = []std.Msg{s}
		add(d)
		d = base()
		c := call
		c.Send = coins
		if len(coins) == 0 {
			continue
		}
		d.Msgs = []std.Msg{c}
		add(d)
	}
	d := base()
	d.Fee = std.NewFee(1, std.Coin{})
	d.Msgs = []std.Msg{send}
	add(d)
	d = base()
	d.Fee = std.NewFee(1, std.NewCoin("foo", 1))
	d.Msgs = []std.Msg{send}
	add(d)
	// Packages EgeKey does not sign.
	files := func(fs ...string) []*std.MemFile {
		var out []*std.MemFile
		for i := 0; i < len(fs); i += 2 {
			out = append(out, &std.MemFile{Name: fs[i], Body: fs[i+1]})
		}
		return out
	}
	okFiles := files("x.gno", "package x\n")
	many := make([]*std.MemFile, 33)
	for i := range many {
		many[i] = &std.MemFile{Name: fmt.Sprintf("f%d.gno", i), Body: "package x\n"}
	}
	runPkg := func(name, path string, fs []*std.MemFile) vm.MsgRun {
		return vm.MsgRun{Caller: from, Package: &std.MemPackage{Name: name, Path: path, Files: fs}}
	}
	addPkg := func(name, path string, fs []*std.MemFile) vm.MsgAddPackage {
		return vm.MsgAddPackage{Creator: from, Package: &std.MemPackage{Name: name, Path: path, Files: fs}}
	}
	typed := addPkg("x", "gno.land/r/x", okFiles)
	typed.Package.Type = "x"
	stdlibAll := addPkg("x", "gno.land/r/x", okFiles)
	stdlibAll.Package.Type = gno.MPStdlibAll
	stdlibProd := runPkg("main", "", okFiles)
	stdlibProd.Package.Type = gno.MPStdlibProd
	badSend := runPkg("main", "", okFiles)
	badSend.MaxSend = std.Coins{std.NewCoin("foo", 1)}
	for _, m := range []std.Msg{
		runPkg("x", "", okFiles),                                    // MsgRun package must be "main"
		runPkg("main", "gno.land/e/"+from.String()+"/run", okFiles), // path is set by the chain
		badSend,
		typed,
		stdlibAll,
		stdlibProd,
		addPkg("x", "gno.land/x/y", okFiles),
		addPkg("x", "gno.land/r/X", okFiles),
		addPkg("X", "gno.land/r/x", okFiles),
		addPkg("x", "gno.land/r/x", files("a b.gno", "")),
		addPkg("x", "gno.land/r/x", files("a.gno", "", "a.gno", "")),
		addPkg("x", "gno.land/r/x", files(strings.Repeat("a", 62)+".gno", "")),
		addPkg("x", "gno.land/r/x", files("a.gno", strings.Repeat("a", maxPkgBytes+1))),
		addPkg("x", "gno.land/r/x", files("a.gno", strings.Repeat("a", maxPkgBytes/2), "b.gno", strings.Repeat("b", maxPkgBytes/2+1))),
		addPkg("x", "gno.land/r/x", files("a.gno", strings.Repeat("<", 20000))), // over 96 KB escaped
		addPkg("x", "gno.land/r/x", many),
	} {
		d = base()
		d.Msgs = []std.Msg{m}
		add(d)
	}
	// Escapes and bytes Go never writes in a body (gno itself refuses invalid UTF-8, so these are
	// spliced into a valid payload): \ufffd for invalid input, other \u forms, upper-case hex,
	// raw invalid UTF-8, a raw surrogate, raw U+2028, \/ and a raw tab.
	d = base()
	d.Msgs = []std.Msg{addPkg("x", "gno.land/r/x", files("a.gno", "QQ"))}
	tmpl := legacy(d)
	for _, bad := range []string{`\ufffd`, `\u0041`, `\u003C`, `\u00e9`, `\ud800`, "\xff", "\xed\xa0\x80", "\xc0\x80",
		"\xe2\x80\xa8", `\/`, "\t", `\u000a`, `\u0022`, `\x41`} {
		out = append(out, []byte(strings.Replace(string(tmpl), "QQ", bad, 1)))
	}
	// Two messages, none, and another message type.
	d = base()
	d.Msgs = []std.Msg{bank.MsgMultiSend{}}
	func() {
		defer func() { recover() }()
		add(d)
	}()
	d = base()
	d.Msgs = []std.Msg{send, send}
	add(d)
	d = base()
	d.Msgs = []std.Msg{send, addPkg("x", "gno.land/r/x", okFiles)}
	add(d)
	d = base()
	d.Msgs = []std.Msg{}
	add(d)
	// Calls outside realms, odd function names, too many or too long arguments.
	for _, c := range []vm.MsgCall{
		{Caller: from, PkgPath: "gno.land/p/demo/x", Func: "F"},
		{Caller: from, PkgPath: "gno.land/r/X", Func: "F"},
		{Caller: from, PkgPath: "gno.land/r//x", Func: "F"},
		{Caller: from, PkgPath: "gno.land/r/x/", Func: "F"},
		{Caller: from, PkgPath: "gno.land/r/x", Func: "1F"},
		{Caller: from, PkgPath: "gno.land/r/x", Func: ""},
		{Caller: from, PkgPath: "gno.land/r/x", Func: "F.G"},
		{Caller: from, PkgPath: "gno.land/r/x", Func: "F", Args: make([]string, 9)},
		{Caller: from, PkgPath: "gno.land/r/x", Func: "F", Args: []string{strings.Repeat("a", 257)}},
	} {
		d = base()
		d.Msgs = []std.Msg{c}
		add(d)
	}
	d = base()
	d.Msgs = []std.Msg{send}
	d.ChainID = "Onyx-1"
	add(d)
	d.ChainID = ""
	add(d)
	d.ChainID = "onyx-1"
	d.Memo = strings.Repeat("m", 257)
	add(d)
	// The current fee rendering is valid on chain but not what EgeKey signs.
	d = base()
	d.Msgs = []std.Msg{send}
	cur, err := std.GetSignaturePayload(d)
	if err != nil {
		panic(err)
	}
	out = append(out, cur)
	return out
}

func mutate(r *rand.Rand, p []byte) []byte {
	q := append([]byte(nil), p...)
	i := r.IntN(len(q))
	switch r.IntN(7) {
	case 0: // replace a byte
		q[i] = byte(0x20 + r.IntN(0x5f))
	case 1: // delete a byte
		q = append(q[:i], q[i+1:]...)
	case 2: // insert a byte
		q = append(q[:i], append([]byte{byte(0x20 + r.IntN(0x5f))}, q[i:]...)...)
	case 3: // swap neighbours
		if i+1 < len(q) {
			q[i], q[i+1] = q[i+1], q[i]
		}
	case 4: // whitespace after a separator
		for j := i; j < len(q); j++ {
			if q[j] == ':' || q[j] == ',' {
				q = append(q[:j+1], append([]byte{' '}, q[j+1:]...)...)
				break
			}
		}
	case 5: // duplicate a slice (repeated keys or values)
		j := i + r.IntN(len(q)-i)
		q = append(q[:j], append(append([]byte(nil), q[i:j]...), q[j:]...)...)
	case 6: // a digit changed into another (still well-formed, different value)
		for j := i; j < len(q); j++ {
			if q[j] >= '0' && q[j] <= '9' {
				q[j] = byte('0' + r.IntN(10))
				break
			}
		}
	}
	return q
}

func genVectors(path string, n int, seed uint64) error {
	g := vgen{rand.New(rand.NewPCG(seed, 0xE6E))}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	var valid [][]byte
	counts := map[byte]int{}
	emit := func(kind byte, p []byte) {
		counts[kind]++
		fmt.Fprintf(w, "%c %s\n", kind, hex.EncodeToString(p))
	}
	for len(valid) < n {
		p := legacy(g.doc())
		if len(p) > maxPayload {
			emit('X', p)
			continue
		}
		valid = append(valid, p)
		emit('P', p)
	}
	for _, p := range g.mustReject() {
		emit('X', p)
	}
	// Largest accepted package: exactly maxPkgBytes decoded, 30000 of them escaped (\n), so the
	// payload is close to maxPayload.
	big := std.SignDoc{ChainID: "onyx-1", Fee: std.NewFee(1, std.NewCoin("ugnot", 1)),
		Msgs: []std.Msg{vm.MsgAddPackage{Creator: g.addr(), Package: &std.MemPackage{Name: "x", Path: "gno.land/r/x",
			Files: []*std.MemFile{{Name: "a.gno", Body: strings.Repeat("a", maxPkgBytes-30000-2)},
				{Name: "b.gno", Body: strings.Repeat("\n", 30000)}, {Name: "c.gno", Body: "ab"}}}}}}
	p := legacy(big)
	if len(p) > maxPayload {
		return fmt.Errorf("largest package vector is %d bytes, over %d", len(p), maxPayload)
	}
	valid = append(valid, p)
	emit('P', p)
	// Real packages read the way gnokey reads them (this sets the package type).
	for _, rp := range []struct{ kind, dir, path string }{
		{"addpkg", "../../publish/egekey-gno-realm", "gno.land/r/nym-emresensoy013/egekey"},
		{"run", "../../publish/egekey-gno-realm/egekey.gno", ""},
	} {
		if _, err := os.Stat(rp.dir); err != nil {
			continue
		}
		pkg, err := readPackage(rp.kind, rp.dir, rp.path)
		if err != nil {
			return err
		}
		var m std.Msg = vm.MsgAddPackage{Creator: g.addr(), Package: pkg}
		if rp.kind == "run" {
			m = vm.MsgRun{Caller: g.addr(), Package: pkg}
		}
		p := legacy(std.SignDoc{ChainID: "onyx-1", Fee: std.NewFee(1, std.NewCoin("ugnot", 1)), Msgs: []std.Msg{m}})
		valid = append(valid, p)
		emit('P', p)
	}
	for _, p := range valid {
		for range 25 {
			emit('M', mutate(g.r, p))
		}
	}
	fmt.Printf("vectors: %d valid, %d must-reject, %d mutations\n", counts['P'], counts['X'], counts['M'])
	return w.Flush()
}

// fields is what the C test prints for an accepted payload: the values the device displays.
type fields struct {
	AccountNumber string   `json:"account_number"`
	Sequence      string   `json:"sequence"`
	ChainID       string   `json:"chain_id"`
	Fee           string   `json:"fee"`
	Gas           string   `json:"gas"`
	Memo          string   `json:"memo"`
	Type          string   `json:"type"`
	From          string   `json:"from"`
	To            string   `json:"to"`
	Amount        string   `json:"amount"`
	Caller        string   `json:"caller"`
	Pkg           string   `json:"pkg"`
	Func          string   `json:"func"`
	Send          string   `json:"send"`
	MaxDeposit    string   `json:"max_deposit"`
	Args          []string `json:"args"`
	Creator       string   `json:"creator"`
	MaxSend       string   `json:"max_send"`
	PkgName       string   `json:"pkg_name"`
	PkgType       string   `json:"pkg_type"`
	Files         []struct {
		Name   string `json:"name"`
		Size   int    `json:"size"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
	PkgSHA256 string `json:"pkg_sha256"`
}

// payloadBodies reads the file bodies out of a package payload with encoding/json.
func payloadBodies(payload []byte) ([]string, error) {
	var raw struct {
		Msgs []struct {
			Package struct {
				Files []struct {
					Body string `json:"body"`
				} `json:"files"`
			} `json:"package"`
		} `json:"msgs"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, err
	}
	if len(raw.Msgs) != 1 {
		return nil, fmt.Errorf("%d msgs", len(raw.Msgs))
	}
	var out []string
	for _, f := range raw.Msgs[0].Package.Files {
		out = append(out, f.Body)
	}
	return out, nil
}

// PackageHash is the hash EgeKey shows for a package: SHA-256 of the "sha256sum" lines of its
// files sorted by name, the same as `LC_ALL=C sha256sum <files sorted> | sha256sum`.
func PackageHash(files []*std.MemFile) [32]byte {
	sorted := append([]*std.MemFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var b strings.Builder
	for _, f := range sorted {
		fmt.Fprintf(&b, "%x  %s\n", sha256.Sum256([]byte(f.Body)), f.Name)
	}
	return sha256.Sum256([]byte(b.String()))
}

func unhexStr(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func u64(s string) uint64 {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		panic(err)
	}
	return v
}

func ugnot(s string) std.Coins {
	v := int64(u64(s))
	if v == 0 {
		return std.Coins{}
	}
	return std.Coins{std.NewCoin("ugnot", v)}
}

func addrOf(s string) crypto.Address {
	a, err := crypto.AddressFromBech32(unhexStr(s))
	if err != nil {
		panic(err)
	}
	return a
}

// rebuild makes the sign payload, through gno, from the fields the device displays.
func rebuild(fl fields, payload []byte) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	d := std.SignDoc{
		ChainID:       unhexStr(fl.ChainID),
		AccountNumber: u64(fl.AccountNumber),
		Sequence:      u64(fl.Sequence),
		Fee:           std.NewFee(int64(u64(fl.Gas)), std.NewCoin("ugnot", int64(u64(fl.Fee)))),
		Memo:          unhexStr(fl.Memo),
	}
	switch fl.Type {
	case "send":
		d.Msgs = []std.Msg{bank.MsgSend{FromAddress: addrOf(fl.From), ToAddress: addrOf(fl.To), Amount: ugnot(fl.Amount)}}
	case "call":
		var args []string
		for _, a := range fl.Args {
			args = append(args, unhexStr(a))
		}
		d.Msgs = []std.Msg{vm.MsgCall{Caller: addrOf(fl.Caller), Send: ugnot(fl.Send), MaxDeposit: ugnot(fl.MaxDeposit),
			PkgPath: unhexStr(fl.Pkg), Func: unhexStr(fl.Func), Args: args}}
	case "run", "addpkg":
		bodies, err := payloadBodies(payload)
		if err != nil {
			return nil, err
		}
		if len(bodies) != len(fl.Files) {
			return nil, fmt.Errorf("device shows %d files, payload has %d", len(fl.Files), len(bodies))
		}
		var fs []*std.MemFile
		for i, f := range fl.Files {
			sum := sha256.Sum256([]byte(bodies[i]))
			if f.Size != len(bodies[i]) || f.SHA256 != hex.EncodeToString(sum[:]) {
				return nil, fmt.Errorf("file %d: device size/hash %d %s, payload %d %x", i, f.Size, f.SHA256, len(bodies[i]), sum)
			}
			fs = append(fs, &std.MemFile{Name: unhexStr(f.Name), Body: bodies[i]})
		}
		if h := PackageHash(fs); fl.PkgSHA256 != hex.EncodeToString(h[:]) {
			return nil, fmt.Errorf("package hash: device %s, here %x", fl.PkgSHA256, h)
		}
		pkg := &std.MemPackage{Name: unhexStr(fl.PkgName), Path: unhexStr(fl.Pkg), Files: fs}
		if fl.PkgType != "" {
			pkg.Type = gno.MemPackageType(fl.PkgType)
		}
		if fl.Type == "run" {
			d.Msgs = []std.Msg{vm.MsgRun{Caller: addrOf(fl.Caller), Send: ugnot(fl.Send), MaxDeposit: ugnot(fl.MaxDeposit),
				MaxSend: ugnot(fl.MaxSend), Package: pkg}}
		} else {
			d.Msgs = []std.Msg{vm.MsgAddPackage{Creator: addrOf(fl.Creator), Send: ugnot(fl.Send),
				MaxDeposit: ugnot(fl.MaxDeposit), Package: pkg}}
		}
	default:
		return nil, fmt.Errorf("type %q", fl.Type)
	}
	return std.GetSignaturePayloadLegacy(d)
}

func readLines(path string) ([]string, error) {
	bz, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimRight(string(bz), "\n"), "\n"), nil
}

func checkVectors(vecPath, resPath string) error {
	vecs, err := readLines(vecPath)
	if err != nil {
		return err
	}
	res, err := readLines(resPath)
	if err != nil {
		return err
	}
	if len(vecs) != len(res) {
		return fmt.Errorf("%d vectors, %d results", len(vecs), len(res))
	}
	var failures int
	stats := map[string]int{}
	for i := range vecs {
		kind := vecs[i][0]
		payload, _ := hex.DecodeString(vecs[i][2:])
		accepted := strings.HasPrefix(res[i], "A ")
		stats[fmt.Sprintf("%c %v", kind, accepted)]++
		if kind == 'P' {
			for _, t := range []string{"send", "call", "run", "addpkg"} {
				if strings.Contains(res[i], `"type":"`+t+`"`) {
					stats[t]++
				}
			}
		}
		bad := func(format string, a ...any) {
			failures++
			if failures <= 20 {
				shown := payload
				if len(shown) > 600 {
					shown = shown[:600]
				}
				fmt.Printf("FAIL line %d (%c): %s\n  payload %q\n", i+1, kind, fmt.Sprintf(format, a...), shown)
			}
		}
		switch {
		case kind == 'P' && !accepted:
			bad("valid payload rejected: %s", res[i])
		case kind == 'X' && accepted:
			bad("payload outside the EgeKey subset accepted")
		}
		if !accepted {
			continue
		}
		var fl fields
		if err := json.Unmarshal([]byte(res[i][2:]), &fl); err != nil {
			bad("result %q: %v", res[i], err)
			continue
		}
		again, err := rebuild(fl, payload)
		if err != nil {
			bad("displayed fields do not form a gno tx: %v", err)
			continue
		}
		if string(again) != string(payload) {
			bad("displayed fields rebuild a different payload:\n  %s", again)
		}
	}
	fmt.Printf("checked %d vectors: valid accepted %d (send %d, call %d, run %d, addpkg %d), must-reject rejected %d, "+
		"mutations accepted %d / rejected %d\n", len(vecs), stats["P true"], stats["send"], stats["call"], stats["run"],
		stats["addpkg"], stats["X false"], stats["M true"], stats["M false"])
	if failures > 0 {
		return fmt.Errorf("%d failures", failures)
	}
	fmt.Println("RESULT: PASS (every accepted payload is exactly what its displayed fields mean to gno)")
	return nil
}
