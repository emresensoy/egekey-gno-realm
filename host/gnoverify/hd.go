// Test vectors for the firmware's BIP39 / BIP32 code (gnoverify -hdvectors file), made with the
// official gno code: bip39.NewMnemonic, then gnokey's own keybase (keys.NewInMemory +
// CreateAccount: bip39.NewSeed, hd.ComputeMastersFromSeed, hd.DerivePrivateKeyForPath on
// 44'/118'/account'/0/index). The address comes from the keybase, the private key from the hd
// functions; both must agree.
//
// Line format: H <entropy hex> <passphrase hex or -> <account> <index> <words joined by ','>
//
//	<private key hex> <compressed pubkey hex> <address>
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/crypto/bip39"
	"github.com/gnolang/gno/tm2/pkg/crypto/hd"
	"github.com/gnolang/gno/tm2/pkg/crypto/keys"
	gnosecp "github.com/gnolang/gno/tm2/pkg/crypto/secp256k1"
)

func hdVector(entropy []byte, pass string, account, index uint32) (string, error) {
	mnemonic, err := bip39.NewMnemonic(entropy)
	if err != nil {
		return "", err
	}
	words := strings.Fields(mnemonic)
	if len(words) != 24 {
		return "", fmt.Errorf("%d words", len(words))
	}
	seed, err := bip39.NewSeedWithErrorChecking(mnemonic, pass)
	if err != nil {
		return "", err
	}
	master, ch := hd.ComputeMastersFromSeed(seed)
	path := hd.NewFundraiserParams(account, crypto.CoinType, index).String()
	priv, err := hd.DerivePrivateKeyForPath(master, ch, path)
	if err != nil {
		return "", err
	}
	pub := gnosecp.PrivKeySecp256k1(priv).PubKey().(gnosecp.PubKeySecp256k1)

	// gnokey's path, independently: the keybase must give the same address.
	kb := keys.NewInMemory()
	info, err := kb.CreateAccount("v", mnemonic, pass, "pw", account, index)
	if err != nil {
		return "", err
	}
	if info.GetAddress() != pub.Address() {
		return "", fmt.Errorf("keybase address %s != hd address %s", info.GetAddress(), pub.Address())
	}
	ph := "-"
	if pass != "" {
		ph = hex.EncodeToString([]byte(pass))
	}
	return fmt.Sprintf("H %x %s %d %d %s %x %x %s\n", entropy, ph, account, index, strings.Join(words, ","), priv[:],
		pub[:], info.GetAddress()), nil
}

func writeHDVectors(path string) error {
	var b strings.Builder
	type tc struct {
		ent     []byte
		pass    string
		account uint32
		index   uint32
	}
	fill := func(v byte) []byte { return []byte(strings.Repeat(string([]byte{v}), 32)) }
	cases := []tc{
		{fill(0x00), "", 0, 0}, {fill(0x00), "TREZOR", 0, 0}, {fill(0x7f), "", 0, 0},
		{fill(0x80), "", 0, 0}, {fill(0xff), "", 0, 0}, {fill(0xff), "TREZOR", 1, 2},
	}
	for i := 0; i < 64; i++ {
		e := make([]byte, 32)
		if _, err := rand.Read(e); err != nil {
			return err
		}
		pass := ""
		if i%8 == 7 {
			pass = fmt.Sprintf("egekey passphrase %d", i)
		}
		cases = append(cases, tc{e, pass, uint32(i % 3), uint32(i % 5)})
	}
	for _, c := range cases {
		line, err := hdVector(c.ent, c.pass, c.account, c.index)
		if err != nil {
			return err
		}
		b.WriteString(line)
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}
