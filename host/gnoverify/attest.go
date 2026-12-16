// SE050 attestation check (gnoverify -attest).
//
// The firmware's "attest <tx|test> <nonce>" command prints EGEKEY_ATTEST (an attested read of an
// EgeKey public key, signed by NXP's factory attestation key 0xF0000012) and EGEKEY_ATTEST_CERT
// (that key's X.509 certificate, object 0xF0000013). This checks, for applet 3.x (SE050C1):
//   - the certificate parses and holds a NIST P-256 key,
//   - the attestation signature (ECDSA, SHA-256) over
//     data || attributes || timestamp || freshness || chip ID verifies with that key,
//   - the freshness value is the nonce the host sent,
//   - the attested data is the key the device reports, and gives the same Gno.land address,
//   - the attributes name the same object, say it was generated inside the SE (origin
//     INTERNAL; EXTERNAL for the imported wallet key 0x45474B03) and carry its policy (decoded, no import/export or write right expected),
//   - the certificate belongs to this chip (subject CN and serial number carry the chip ID),
//   - optionally, the certificate chains to NXP CA certificates given with -ca.
//
// Applet 7.x (SE050E2) uses a different signed-data layout; it is reported, not verified.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	gnosecp "github.com/gnolang/gno/tm2/pkg/crypto/secp256k1"
)

type attestRecord struct {
	OK          bool   `json:"ok"`
	Err         string `json:"err"`
	Variant     string `json:"variant"`
	Applet      string `json:"applet"`
	Key         string `json:"key"` // tx, wallet or test
	KeyID       string `json:"key_id"`
	AttestKeyID string `json:"attest_key_id"`
	Address     string `json:"address"`
	NonceIn     string `json:"nonce_in"`
	Data        string `json:"data"`
	Attributes  string `json:"attributes"`
	Timestamp   string `json:"timestamp"`
	NonceOut    string `json:"nonce_out"`
	ChipID      string `json:"chip_id"`
	Cmd         string `json:"cmd"`
	ObjSize     string `json:"obj_size"`
	Signature   string `json:"signature"`
}

type attestCert struct {
	OK     bool   `json:"ok"`
	Err    string `json:"err"`
	CertID string `json:"cert_id"`
	DER    string `json:"der"`
}

// Policy bits (hostlib se05x_const.h, POLICY_OBJ_*).
var policyBits = []struct {
	bit  uint32
	name string
}{
	{0x80000000, "TLS_KDF"}, {0x40000000, "TLS_PMS"}, {0x20000000, "FORBID_ALL"},
	{0x10000000, "SIGN"}, {0x08000000, "VERIFY"}, {0x04000000, "KA"}, {0x02000000, "ENC"},
	{0x01000000, "DEC"}, {0x00800000, "KDF"}, {0x00400000, "WRAP"}, {0x00200000, "READ"},
	{0x00100000, "WRITE"}, {0x00080000, "GEN"}, {0x00040000, "DELETE"}, {0x00020000, "REQUIRE_SM"},
	{0x00010000, "REQUIRE_PCR"}, {0x00008000, "ATTESTATION"}, {0x00001000, "IMPORT_EXPORT"},
	{0x00000800, "FORBID_DERIVED_OUTPUT"},
}

func policyNames(ar uint32) string {
	var n []string
	for _, b := range policyBits {
		if ar&b.bit != 0 {
			n = append(n, b.name)
		}
	}
	if ar&^0xFFFFF800 != 0 {
		n = append(n, fmt.Sprintf("other 0x%08X", ar&^0xFFFFF800))
	}
	return strings.Join(n, "|")
}

func readAttest(in io.Reader) (*attestRecord, *attestCert, error) {
	var rec *attestRecord
	var cert *attestCert
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "EGEKEY_ATTEST_CERT "); i >= 0 {
			var c attestCert
			if err := json.Unmarshal([]byte(line[i+len("EGEKEY_ATTEST_CERT "):]), &c); err == nil && c.OK {
				cert = &c
			}
		} else if i := strings.Index(line, "EGEKEY_ATTEST "); i >= 0 {
			var r attestRecord
			if err := json.Unmarshal([]byte(line[i+len("EGEKEY_ATTEST "):]), &r); err == nil && r.OK {
				rec = &r
			}
		}
	}
	if rec == nil || cert == nil {
		return nil, nil, fmt.Errorf("no successful EGEKEY_ATTEST and EGEKEY_ATTEST_CERT lines found")
	}
	return rec, cert, sc.Err()
}

// loadCAs splits the certificates in dir into self-signed roots and intermediates, so a chain
// must end at a root, not at an intermediate.
func loadCAs(dir string) (roots, inter *x509.CertPool, n int, err error) {
	roots, inter = x509.NewCertPool(), x509.NewCertPool()
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		return nil, nil, 0, err
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for len(b) > 0 {
			var der []byte
			if blk, rest := pem.Decode(b); blk != nil {
				der, b = blk.Bytes, rest
			} else {
				der, b = b, nil
			}
			if c, err := x509.ParseCertificate(der); err == nil {
				if bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil {
					roots.AddCert(c)
				} else {
					inter.AddCert(c)
				}
				n++
			}
		}
	}
	return roots, inter, n, nil
}

func verifyAttest(c *checker, rec *attestRecord, certRec *attestCert, nonce, caDir string) {
	fmt.Fprintf(c.out, "attestation: %s applet %s, key 0x%s attested by 0x%s, certificate 0x%s\n", rec.Variant,
		rec.Applet, rec.KeyID, rec.AttestKeyID, certRec.CertID)

	// Certificate. The SE object can be longer than the DER certificate it holds: keep the
	// outer SEQUENCE (30 82 LL LL) and report the rest.
	raw := mustHex(certRec.DER)
	der := raw
	if len(raw) > 4 && raw[0] == 0x30 && raw[1] == 0x82 {
		if n := 4 + int(binary.BigEndian.Uint16(raw[2:4])); n <= len(raw) {
			der = raw[:n]
		}
	}
	if len(der) < len(raw) {
		fmt.Fprintf(c.out, "    object 0x%s: %d bytes, certificate %d bytes, trailing %x\n", certRec.CertID, len(raw),
			len(der), raw[len(der):])
	}
	cert, err := x509.ParseCertificate(der)
	c.check(err == nil, "attestation certificate parses as X.509 (%d bytes)", len(der))
	if err != nil {
		return
	}
	fmt.Fprintf(c.out, "    subject: %s\n    issuer:  %s\n    valid:   %s .. %s\n", cert.Subject, cert.Issuer,
		cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02"))
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	c.check(ok && pub.Curve == elliptic.P256(), "certificate key is ECDSA NIST P-256")
	if !ok {
		return
	}

	data, attrs, ts := mustHex(rec.Data), mustHex(rec.Attributes), mustHex(rec.Timestamp)
	nonceOut, chip, sig := mustHex(rec.NonceOut), mustHex(rec.ChipID), mustHex(rec.Signature)

	// Signature.
	if strings.HasPrefix(rec.Applet, "3.") {
		var msg bytes.Buffer
		for _, p := range [][]byte{data, attrs, ts, nonceOut, chip} {
			msg.Write(p)
		}
		h := sha256.Sum256(msg.Bytes())
		c.check(ecdsa.VerifyASN1(pub, h[:], sig),
			"attestation signature verifies (ECDSA P-256 / SHA-256 over data||attributes||timestamp||freshness||chip ID, %d bytes)",
			msg.Len())
		// The same signature must not verify a modified attested key.
		bad := bytes.Clone(msg.Bytes())
		bad[10] ^= 0x01
		hb := sha256.Sum256(bad)
		c.check(!ecdsa.VerifyASN1(pub, hb[:], sig), "signature with one attested-key bit flipped is rejected")
		c.check(nonce == "" || strings.EqualFold(rec.NonceOut, nonce),
			"freshness value from the SE equals the host nonce %s", nonce)
		c.check(rec.NonceIn == rec.NonceOut, "device echoed the nonce it was sent")
	} else {
		c.check(false, "applet %s signed-data layout is not implemented in this verifier (applet 7.x)", rec.Applet)
	}

	// Attested key and address.
	ok = len(data) == 65 && data[0] == 0x04
	c.check(ok, "attested data is an uncompressed public key (65 bytes)")
	if ok {
		pk, err := secp256k1.ParsePubKey(data)
		c.check(err == nil, "attested key is a valid secp256k1 point")
		if err == nil {
			var gp gnosecp.PubKeySecp256k1
			copy(gp[:], pk.SerializeCompressed())
			addr := gp.Address().String()
			c.check(addr == rec.Address, "gno address of the attested key %s equals the device address %s", addr,
				rec.Address)
		}
	}

	// Attributes: ID(4) class(1) authIndicator(1) authAttempts(2) authObjID(4) maxAttempts(2)
	// policy(len, authObjID(4), AR(4)[, ...]) origin(1).
	ok = len(attrs) >= 15
	c.check(ok, "attributes present (%d bytes)", len(attrs))
	if ok {
		id := fmt.Sprintf("%08x", binary.BigEndian.Uint32(attrs[0:4]))
		c.check(id == strings.ToLower(rec.KeyID), "attributes name object 0x%s", id)
		c.check(attrs[4] == 0x01, "object class EC key pair (0x%02X)", attrs[4])
		c.check(attrs[5] == 0x01, "not an authentication object (indicator 0x%02X)", attrs[5])
		origin := attrs[len(attrs)-1]
		if rec.Key == "wallet" || id == "45474b03" { // "key" is in logs from 2026-12-16 on
			// The recovery-phrase wallet key is derived from the 24 words on the ESP32 and imported:
			// the attestation proves it is held in the SE, not that it was born there.
			c.check(origin == 0x01, "origin EXTERNAL: imported wallet key (0x%02X)", origin)
		} else {
			c.check(origin == 0x02, "origin INTERNAL: generated inside the SE (0x%02X)", origin)
		}
		pol := attrs[14 : len(attrs)-1]
		for len(pol) >= 9 {
			l := int(pol[0])
			if l < 8 || len(pol) < 1+l {
				break
			}
			auth := binary.BigEndian.Uint32(pol[1:5])
			ar := binary.BigEndian.Uint32(pol[5:9])
			fmt.Fprintf(c.out, "    policy for session 0x%08X: %s\n", auth, policyNames(ar))
			c.check(ar&(0x00001000|0x00100000) == 0, "policy for 0x%08X has no IMPORT_EXPORT and no WRITE", auth)
			pol = pol[1+l:]
		}
	}

	// Chip ID and certificate.
	// NXP binds the certificate to the chip: subject CN "Attest-<chip ID>", serial number
	// <chip ID> followed by 2 bytes.
	certSerial := fmt.Sprintf("%x", cert.SerialNumber.Bytes())
	c.check(len(chip) == 18 && cert.Subject.CommonName == "Attest-"+strings.ToUpper(rec.ChipID),
		"certificate subject CN is Attest-<chip ID %s>", rec.ChipID)
	c.check(strings.HasPrefix(certSerial, strings.ToLower(rec.ChipID)), "certificate serial %s starts with the chip ID",
		certSerial)

	// Chain to NXP.
	if caDir == "" {
		fmt.Fprintf(c.out, "  [----] chain to an NXP root CA: NOT CHECKED (no -ca directory with NXP CA certificates)\n")
		return
	}
	roots, inter, n, err := loadCAs(caDir)
	if err != nil || n == 0 {
		c.check(false, "load NXP CA certificates from %s (%d found)", caDir, n)
		return
	}
	chains, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	var path []string
	if err == nil && len(chains) > 0 {
		for _, cc := range chains[0] {
			path = append(path, cc.Subject.CommonName)
		}
	}
	c.check(err == nil, "certificate chains to a self-signed NXP root in %s: %s (err %v)", caDir,
		strings.Join(path, " <- "), err)
}

func runAttest(c *checker, in io.Reader, nonce, caDir string) {
	rec, cert, err := readAttest(in)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	verifyAttest(c, rec, cert, nonce, caDir)
}
