package main

import (
	"testing"

	"github.com/gnolang/gno/tm2/pkg/crypto/bip39"
	"github.com/gnolang/gno/tm2/pkg/crypto/keys"
)

// The address must be the one gnokey's keybase gives for the same words.
func TestPhraseEntropyMatchesKeybase(t *testing.T) {
	for i := 0; i < 20; i++ {
		ent, _ := bip39.NewEntropy(256)
		words, _ := bip39.NewMnemonic(ent)
		got, addr, err := phraseEntropy("  " + words + "\n")
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(ent) {
			t.Fatalf("entropy differs")
		}
		kb := keys.NewInMemory()
		info, err := kb.CreateAccount("k", words, "", "", 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if info.GetAddress().String() != addr {
			t.Fatalf("address %s, keybase %s", addr, info.GetAddress())
		}
	}
	if _, _, err := phraseEntropy("abandon abandon"); err == nil {
		t.Fatal("short phrase accepted")
	}
}
