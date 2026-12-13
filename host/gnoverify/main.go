// gnoverify checks EgeKey hardware signatures with the official Gno.land (tm2) crypto code.
//
// It reads the EGEKEY_TEST lines that the firmware prints on the USB serial port and, for each:
//   - recomputes SHA-256 of the test message and compares it with the device digest,
//   - checks the compressed SEC1 public key against the uncompressed one read from the SE,
//   - derives the address with gno's PubKeySecp256k1.Address() and compares it,
//   - verifies the 64-byte R||S signature with gno's PubKeySecp256k1.VerifyBytes(),
//   - checks that the DER signature from the SE and the R||S form agree (with low-S),
//   - checks that modified messages, a modified signature and the high-S twin are rejected.
//
// Across records it checks that the key stayed the same over reboots.
//
// Usage:
//
//	gnoverify [-log serial.log]      verify device output (stdin if no -log)
//	gnoverify -selftest              run the same checks on a software key (verifier self-test)
//	gnoverify -vectors out.txt       write test vectors for the firmware's C helpers
//	gnoverify -hdvectors out.txt     write BIP39/BIP32 vectors (gnokey derivation) for gno_hd
//	gnoverify -attest -log f -nonce N [-ca dir]  check an SE050 attestation (attest.go)
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	gnosecp "github.com/gnolang/gno/tm2/pkg/crypto/secp256k1"
)

type record struct {
	FW                 string `json:"fw"`
	Variant            string `json:"variant"`
	Applet             string `json:"applet"`
	KeyID              string `json:"key_id"`
	KeyCreated         bool   `json:"key_created"`
	Persist            string `json:"persist"`
	Boot               uint32 `json:"boot"`
	Run                uint32 `json:"run"`
	PubkeyUncompressed string `json:"pubkey_uncompressed"`
	Pubkey             string `json:"pubkey"`
	Address            string `json:"address"`
	MsgHex             string `json:"msg_hex"`
	Digest             string `json:"digest"`
	SigDER             string `json:"sig_der"`
	SigRS              string `json:"sig_rs"`
	LowSNormalized     bool   `json:"low_s_normalized"`
	LocalVerify        bool   `json:"local_verify"`
	TamperRejected     bool   `json:"tamper_rejected"`
	SignMs             uint32 `json:"sign_ms"`
	Pass               bool   `json:"pass"`
}

var curveN = secp256k1.S256().N

type checker struct {
	failed int
	out    io.Writer
}

func (c *checker) check(ok bool, format string, args ...any) {
	mark := "PASS"
	if !ok {
		mark = "FAIL"
		c.failed++
	}
	fmt.Fprintf(c.out, "  [%s] %s\n", mark, fmt.Sprintf(format, args...))
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// verifyRecord runs every check on one device record.
func verifyRecord(c *checker, r record) {
	msg := mustHex(r.MsgHex)
	digest := mustHex(r.Digest)
	der := mustHex(r.SigDER)
	rs := mustHex(r.SigRS)
	pub33 := mustHex(r.Pubkey)
	pub65 := mustHex(r.PubkeyUncompressed)

	sum := sha256.Sum256(msg)
	c.check(bytes.Equal(sum[:], digest), "SHA-256(message) matches device digest (single hash, %q)", string(msg))

	parsed, err := secp256k1.ParsePubKey(pub65)
	c.check(err == nil && len(pub65) == 65, "uncompressed public key from SE is a valid secp256k1 point")
	if err == nil {
		c.check(bytes.Equal(parsed.SerializeCompressed(), pub33), "compressed SEC1 key matches (prefix 0x%02x)", pub33[0])
	}
	if len(pub33) != gnosecp.PubKeySecp256k1Size {
		c.check(false, "compressed key length %d", len(pub33))
		return
	}
	var pk gnosecp.PubKeySecp256k1
	copy(pk[:], pub33)

	addr := pk.Address()
	c.check(addr.String() == r.Address, "gno address %s (device %s)", addr.String(), r.Address)
	back, err := crypto.AddressFromBech32(r.Address)
	c.check(err == nil && back == addr, "device address decodes with crypto.AddressFromBech32")

	c.check(len(rs) == 64, "signature is 64-byte R||S")
	c.check(pk.VerifyBytes(msg, rs), "gno PubKeySecp256k1.VerifyBytes(message, R||S) accepts the hardware signature")

	// DER from the secure element vs. R||S sent to the chain.
	derSig, err := ecdsa.ParseDERSignature(der)
	c.check(err == nil, "SE DER signature parses (%d bytes)", len(der))
	if err == nil && len(rs) == 64 {
		r0 := derSig.R()
		s0 := derSig.S()
		rb, sb := r0.Bytes(), s0.Bytes()
		sBig := new(big.Int).SetBytes(sb[:])
		half := new(big.Int).Rsh(curveN, 1)
		wantS := new(big.Int).Set(sBig)
		if sBig.Cmp(half) > 0 {
			wantS.Sub(curveN, sBig)
		}
		c.check(bytes.Equal(rb[:], rs[:32]), "R from DER equals R in R||S")
		c.check(bytes.Equal(wantS.FillBytes(make([]byte, 32)), rs[32:]), "S in R||S is low-S form of DER S")
		c.check((sBig.Cmp(half) > 0) == r.LowSNormalized, "device low-S flag (%v) matches the DER S", r.LowSNormalized)
	}

	// Negative tests: all must be rejected.
	if len(msg) > 0 && len(rs) == 64 {
		m1 := append([]byte{}, msg...)
		m1[len(m1)-1] ^= 0x01
		c.check(!pk.VerifyBytes(m1, rs), "message with one flipped bit is rejected")
		m2 := append(append([]byte{}, msg...), '!')
		c.check(!pk.VerifyBytes(m2, rs), "message with an extra byte is rejected")
		c.check(!pk.VerifyBytes(sum[:], rs), "the digest itself as message is rejected (no double-hash confusion)")
		s1 := append([]byte{}, rs...)
		s1[10] ^= 0x80
		c.check(!pk.VerifyBytes(msg, s1), "signature with a flipped bit is rejected")
		hi := append([]byte{}, rs[:32]...)
		hiS := new(big.Int).Sub(curveN, new(big.Int).SetBytes(rs[32:]))
		hi = append(hi, hiS.FillBytes(make([]byte, 32))...)
		c.check(!pk.VerifyBytes(msg, hi), "high-S twin of the signature is rejected by gno (malleability rule)")
	}
}

func readRecords(in io.Reader) ([]record, []string) {
	var recs []record
	var other []string
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, "EGEKEY_TEST ")
		if i < 0 {
			for _, tag := range []string{"EGEKEY_FAIL", "EGEKEY_INFO", "EGEKEY_OBJECTS"} {
				if strings.Contains(line, tag) {
					other = append(other, strings.TrimSpace(line))
				}
			}
			continue
		}
		var r record
		if err := json.Unmarshal([]byte(line[i+len("EGEKEY_TEST "):]), &r); err != nil {
			other = append(other, "unparsable: "+line)
			continue
		}
		recs = append(recs, r)
	}
	return recs, other
}

func run(c *checker, recs []record) {
	keys := map[string]bool{}
	boots := map[uint32]bool{}
	for i, r := range recs {
		fmt.Fprintf(c.out, "record %d: %s fw %s applet %s key %s boot %d run %d (created %v, persist %s, sign %d ms)\n",
			i+1, r.Variant, r.FW, r.Applet, r.KeyID, r.Boot, r.Run, r.KeyCreated, r.Persist, r.SignMs)
		verifyRecord(c, r)
		c.check(r.Pass && r.LocalVerify && r.TamperRejected, "device reported its own checks as passed")
		keys[r.Pubkey] = true
		boots[r.Boot] = true
	}
	if len(recs) > 1 {
		fmt.Fprintf(c.out, "across records:\n")
		c.check(len(keys) == 1, "one key across %d records and %d boots", len(recs), len(boots))
		if len(boots) > 1 {
			fmt.Fprintf(c.out, "  key persisted across reboots: boots %v\n", sortedBoots(boots))
		}
	}
}

func sortedBoots(m map[uint32]bool) []uint32 {
	var out []uint32
	for b := range m {
		out = append(out, b)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// derEncode writes a DER signature without canonicalising S (the SE may return high S).
func derEncode(r, s *big.Int) []byte {
	enc := func(v *big.Int) []byte {
		b := v.Bytes()
		if len(b) == 0 || b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return append([]byte{0x02, byte(len(b))}, b...)
	}
	body := append(enc(r), enc(s)...)
	return append([]byte{0x30, byte(len(body))}, body...)
}

// softwareRecord builds a record like the firmware's, signed by a software key, so the
// verifier itself can be tested without hardware. Never used for device results.
func softwareRecord(priv gnosecp.PrivKeySecp256k1, forceHighS bool) record {
	pub := priv.PubKey().(gnosecp.PubKeySecp256k1)
	msg := []byte("EgeKey Gno.land hardware signing test v1")
	rs, err := priv.Sign(msg)
	if err != nil {
		panic(err)
	}
	r := new(big.Int).SetBytes(rs[:32])
	s := new(big.Int).SetBytes(rs[32:])
	derS := s
	if forceHighS {
		derS = new(big.Int).Sub(curveN, s) // what an SE may return before normalisation
	}
	parsed, _ := secp256k1.ParsePubKey(pub[:])
	sum := sha256.Sum256(msg)
	return record{
		FW: "selftest", Variant: "software", Applet: "-", KeyID: "-", Persist: "-",
		PubkeyUncompressed: hex.EncodeToString(parsed.SerializeUncompressed()),
		Pubkey:             hex.EncodeToString(pub[:]),
		Address:            pub.Address().String(),
		MsgHex:             hex.EncodeToString(msg),
		Digest:             hex.EncodeToString(sum[:]),
		SigDER:             hex.EncodeToString(derEncode(r, derS)),
		SigRS:              hex.EncodeToString(rs),
		LowSNormalized:     forceHighS,
		LocalVerify:        true, TamperRejected: true, Pass: true,
	}
}

// writeVectors emits lines for firmware/test/host_test.c:
//
//	K <pub65> <pub33> <hash160> <address>
//	S <der> <rs_low> <changed 0|1>
func writeVectors(path string) error {
	var b strings.Builder
	for i := 0; i < 64; i++ {
		priv := gnosecp.GenPrivKey()
		pub := priv.PubKey().(gnosecp.PubKeySecp256k1)
		parsed, _ := secp256k1.ParsePubKey(pub[:])
		fmt.Fprintf(&b, "K %x %x %x %s\n", parsed.SerializeUncompressed(), pub[:], pub.Address().Bytes(), pub.Address().String())

		msg := make([]byte, 32)
		rand.Read(msg)
		rs, _ := priv.Sign(msg)
		r := new(big.Int).SetBytes(rs[:32])
		s := new(big.Int).SetBytes(rs[32:])
		high := i%2 == 1
		derS := s
		if high {
			derS = new(big.Int).Sub(curveN, s)
		}
		changed := 0
		if high {
			changed = 1
		}
		fmt.Fprintf(&b, "S %x %x %d\n", derEncode(r, derS), rs, changed)
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func main() {
	logPath := flag.String("log", "", "serial log with EGEKEY_TEST lines (default: stdin)")
	self := flag.Bool("selftest", false, "verify software-signed records (tests this tool, not the device)")
	vectors := flag.String("vectors", "", "write C test vectors to this file and exit")
	hdVectors := flag.String("hdvectors", "", "write BIP39/BIP32 test vectors (official gno code) to this file and exit")
	attest := flag.Bool("attest", false, "check EGEKEY_ATTEST / EGEKEY_ATTEST_CERT lines (SE050 attestation)")
	nonce := flag.String("nonce", "", "with -attest: the nonce (hex) the host sent")
	caDir := flag.String("ca", "", "with -attest: directory with NXP CA certificates (PEM or DER)")
	flag.Parse()

	if *hdVectors != "" {
		if err := writeHDVectors(*hdVectors); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}
	if *vectors != "" {
		if err := writeVectors(*vectors); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}

	c := &checker{out: os.Stdout}
	if *attest {
		in := io.Reader(os.Stdin)
		if *logPath != "" {
			f, err := os.Open(*logPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			defer f.Close()
			in = f
		}
		runAttest(c, in, *nonce, *caDir)
	} else if *self {
		fmt.Println("SELF-TEST with software keys (not hardware results)")
		priv := gnosecp.GenPrivKey()
		a, b := softwareRecord(priv, false), softwareRecord(priv, true)
		a.Boot, b.Boot = 1, 2
		run(c, []record{a, b})
		// A wrong record must fail.
		bad := softwareRecord(priv, false)
		bad.MsgHex = hex.EncodeToString([]byte("EgeKey Gno.land hardware signing test v2"))
		quiet := &checker{out: io.Discard}
		verifyRecord(quiet, bad)
		c.check(quiet.failed > 0, "a record with a modified message fails verification (%d checks failed)", quiet.failed)
	} else {
		in := io.Reader(os.Stdin)
		if *logPath != "" {
			f, err := os.Open(*logPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			defer f.Close()
			in = f
		}
		recs, other := readRecords(in)
		for _, o := range other {
			fmt.Println("device:", o)
		}
		if len(recs) == 0 {
			fmt.Println("no EGEKEY_TEST records found")
			os.Exit(1)
		}
		run(c, recs)
	}
	if c.failed > 0 {
		fmt.Printf("RESULT: FAIL (%d checks failed)\n", c.failed)
		os.Exit(1)
	}
	fmt.Println("RESULT: PASS")
}
