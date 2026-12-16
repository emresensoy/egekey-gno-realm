package main

import (
	"bufio"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/gnolang/gno/tm2/pkg/crypto/bip39"
	"github.com/gnolang/gno/tm2/pkg/crypto/hd"
	"github.com/gnolang/gno/tm2/pkg/crypto/secp256k1"
)

// cmdSeedImport stores an existing 24-word phrase in the device (development builds only).
// The words are read from the terminal with echo off, checked here (BIP39 checksum) and turned
// into the 32-byte entropy; only the entropy goes to the device, which derives the same
// m/44'/118'/0'/0/0 key, shows the address and stores key and entropy in the SE after a button
// hold. Nothing is printed or written to disk except the derived address.
//
// The words pass through this computer, so the key is only as safe as this computer was while
// they were typed. Use it only for a phrase that already lives in a software wallet.
func cmdSeedImport(args []string) error {
	fs := flag.NewFlagSet("seedimport", flag.ExitOnError)
	fs.BoolVar(verbose, "v", false, "show device console output")
	expect := fs.String("expect", "", "stop unless the words give this g1 address")
	fs.Parse(args)

	words, err := readHidden("recovery phrase (24 words, not shown): ")
	if err != nil {
		return err
	}
	entropy, addr, err := phraseEntropy(words)
	words = ""
	if err != nil {
		return err
	}
	defer wipe(entropy)
	fmt.Printf("address        %s (m/44'/118'/0'/0/0, as gnokey)\n", addr)
	if *expect != "" && *expect != addr {
		return fmt.Errorf("the words give %s, not %s: nothing sent", addr, *expect)
	}

	d, err := openDevice()
	if err != nil {
		return err
	}
	defer d.Close()
	line := "seedimport " + hex.EncodeToString(entropy)
	fmt.Println("device         check the address on the screen, then hold USER on the last page (BOOT rejects)")
	kind, rest, err := d.command(line, 6*time.Minute, "EGEKEY_SEEDIMPORT", "EGEKEY_ERR", "EGEKEY_BUSY")
	line = ""
	if err != nil {
		return err
	}
	if kind != "EGEKEY_SEEDIMPORT" {
		return fmt.Errorf("device: %s %s", kind, rest)
	}
	fmt.Println("result        ", rest)
	if !strings.HasPrefix(rest, `{"ok":true`) {
		return fmt.Errorf("not stored")
	}
	if !strings.Contains(rest, `"address":"`+addr+`"`) {
		return fmt.Errorf("device address differs from %s", addr)
	}
	return nil
}

// readHidden reads one line from the terminal with echo turned off.
func readHidden(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	off := exec.Command("stty", "-echo")
	off.Stdin = os.Stdin
	if err := off.Run(); err != nil {
		return "", fmt.Errorf("cannot turn terminal echo off (run it in a terminal): %w", err)
	}
	defer func() {
		on := exec.Command("stty", "echo")
		on.Stdin = os.Stdin
		on.Run()
		fmt.Fprintln(os.Stderr)
	}()
	s, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && s == "" {
		return "", err
	}
	return s, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// phraseEntropy checks a 24-word BIP39 phrase and returns its 32-byte entropy and the gno address
// of m/44'/118'/0'/0/0 (no passphrase), as gnokey derives it.
func phraseEntropy(words string) ([]byte, string, error) {
	mnemonic := strings.Join(strings.Fields(strings.ToLower(words)), " ")
	if len(strings.Fields(mnemonic)) != 24 || !bip39.IsMnemonicValid(mnemonic) {
		return nil, "", fmt.Errorf("not a valid 24-word BIP39 phrase (word or checksum wrong)")
	}
	full, err := bip39.MnemonicToByteArray(mnemonic)
	if err != nil || len(full) != 33 {
		return nil, "", fmt.Errorf("phrase to entropy: %v", err)
	}
	entropy := append([]byte(nil), full[:32]...)
	wipe(full)
	if again, err := bip39.NewMnemonic(entropy); err != nil || again != mnemonic {
		wipe(entropy)
		return nil, "", fmt.Errorf("entropy does not give the same phrase back")
	}
	seed := bip39.NewSeed(mnemonic, "")
	master, chain := hd.ComputeMastersFromSeed(seed)
	wipe(seed)
	priv, err := hd.DerivePrivateKeyForPath(master, chain, hd.NewFundraiserParams(0, 118, 0).String())
	wipe(master[:])
	if err != nil {
		wipe(entropy)
		return nil, "", err
	}
	addr := secp256k1.PrivKeySecp256k1(priv).PubKey().Address().String()
	wipe(priv[:])
	return entropy, addr, nil
}
