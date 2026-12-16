// egekeytx builds Gno.land transactions, has the EgeKey device sign them after the owner
// approves them on its screen, checks the signature with the official gnolang/gno code and
// broadcasts them.
//
// The private key never leaves the secure element; this tool has no signing code. It builds
// the sign payload with std.GetSignaturePayloadLegacy (gno v1.8.1), sends the bytes to the
// device, and accepts the answer only if std.VerifySignaturePayload accepts it.
//
//	egekeytx info
//	(every command: -key auto|wallet|tx; auto = the recovery-phrase wallet key if the device has
//	one, else the SE-generated transaction key)
//	egekeytx send -to g1... -amount 1000ugnot [-memo text] [-broadcast]
//	egekeytx call -pkg gno.land/r/... -func Name [-arg a -arg b] [-send 1ugnot] [-broadcast]
//	egekeytx addpkg -dir DIR -pkgpath gno.land/r/... [-send ..] [-max-deposit ..] [-broadcast]
//	egekeytx run -dir FILE_OR_DIR [-max-send 1ugnot] [-send ..] [-broadcast]
//	(addpkg / run: the device shows file names, sizes and the package hash, not the code)
//	egekeytx sign -tx unsigned.json [-broadcast]      (e.g. from "gnokey maketx ... ")
//	egekeytx broadcast -tx signed.json
//	egekeytx vectors -gen file | -check file -results file   (parser tests, no device)
//	egekeytx seedimport [-expect g1...]   (development builds: store an existing 24-word phrase)
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/gnolang/gno/gno.land/pkg/gnoclient"
	"github.com/gnolang/gno/gno.land/pkg/sdk/vm"
	gno "github.com/gnolang/gno/gnovm/pkg/gnolang"
	"github.com/gnolang/gno/tm2/pkg/amino"
	rpcclient "github.com/gnolang/gno/tm2/pkg/bft/rpc/client"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/crypto/secp256k1"
	"github.com/gnolang/gno/tm2/pkg/sdk/bank"
	"github.com/gnolang/gno/tm2/pkg/std"
)

var (
	verbose = new(bool)
	remote  = new(string)
	chainID = new(string)
	keyName = new(string)
)

func usage() {
	fmt.Fprintln(os.Stderr, "egekeytx: sign Gno.land transactions on an EgeKey device. Built on Gno.land: https://gno.land")
	fmt.Fprintln(os.Stderr, "usage: egekeytx info | send | call | addpkg | run | sign | broadcast | vectors | seedimport  (-h for flags)")
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "info":
		err = cmdInfo(args)
	case "send", "call", "addpkg", "run", "sign":
		err = cmdTx(cmd, args)
	case "broadcast":
		err = cmdBroadcast(args)
	case "vectors":
		err = cmdVectors(args)
	case "seedimport":
		err = cmdSeedImport(args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func commonFlags(fs *flag.FlagSet) {
	fs.BoolVar(verbose, "v", false, "show device console output")
	fs.StringVar(remote, "remote", defaultRemotes,
		"RPC endpoints, comma-separated: the synced one with the highest block is used")
	fs.StringVar(chainID, "chainid", "onyx-1", "chain ID")
	fs.StringVar(keyName, "key", "auto", "device key: auto, wallet (24 words) or tx (SE-generated)")
}

// deviceKey reads the selected key's state from the device.
func deviceKey(d *device) (string, *txInfo, error) {
	switch *keyName {
	case "wallet", "auto":
		w, err := d.walletInfo()
		if err != nil {
			return "", nil, err
		}
		if w.State == "ready" || *keyName == "wallet" {
			return "wallet", w, nil
		}
		fallthrough
	case "tx":
		t, err := d.txInfo()
		return "tx", t, err
	}
	return "", nil, fmt.Errorf("-key %q: want auto, wallet or tx", *keyName)
}

// The official onyx RPC, then the onyx nodes of Onbloc (the endpoint in Adena's chain config)
// and Cumulo. All three gave the same chain on 2026-12-13, when the official one returned 502s.
// Any node is only a relay: the device signs exactly the payload it shows, and a node that lied
// about account number or sequence would only make the tx fail.
const defaultRemotes = "https://rpc.onyx.testnets.gno.land:443,https://onyx.rpc.onbloc.xyz:443," +
	"https://gno.rpc.testnet.cumulo.me:443"

// client asks every endpoint for its status in parallel and uses the one that serves -chainid,
// is not catching up and has the highest block.
func client() (*gnoclient.Client, *rpcclient.RPCClient, error) {
	urls := strings.Split(*remote, ",")
	type answer struct {
		url    string
		rpc    *rpcclient.RPCClient
		height int64
		err    error
	}
	ch := make(chan answer, len(urls))
	for _, u := range urls {
		go func(u string) {
			rpc, err := rpcclient.NewHTTPClient(u)
			if err != nil {
				ch <- answer{url: u, err: err}
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			st, err := rpc.Status(ctx, nil)
			switch {
			case err != nil:
			case st.NodeInfo.Network != *chainID:
				err = fmt.Errorf("serves %q, not %q", st.NodeInfo.Network, *chainID)
			case st.SyncInfo.CatchingUp:
				err = errors.New("catching up")
			case time.Since(st.SyncInfo.LatestBlockTime) > 5*time.Minute:
				err = fmt.Errorf("last block %s old", time.Since(st.SyncInfo.LatestBlockTime).Round(time.Second))
			}
			if err != nil {
				ch <- answer{url: u, err: err}
				return
			}
			ch <- answer{url: u, rpc: rpc, height: st.SyncInfo.LatestBlockHeight}
		}(strings.TrimSpace(u))
	}
	var best answer
	var failed []string
	for range urls {
		a := <-ch
		if a.err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", a.url, a.err))
		} else if best.rpc == nil || a.height > best.height {
			best = a
		}
	}
	for _, f := range failed {
		fmt.Fprintln(os.Stderr, "rpc skipped  ", f)
	}
	if best.rpc == nil {
		return nil, nil, fmt.Errorf("no usable RPC endpoint for %s", *chainID)
	}
	fmt.Printf("rpc            %s (block %d)\n", best.url, best.height)
	return &gnoclient.Client{RPCClient: best.rpc}, best.rpc, nil
}

// devicePubKey reads the selected key from the device and checks that the address it reports is
// the one gno derives from the public key.
func devicePubKey(d *device) (secp256k1.PubKeySecp256k1, crypto.Address, error) {
	var pub secp256k1.PubKeySecp256k1
	which, info, err := deviceKey(d)
	if err != nil {
		return pub, crypto.Address{}, err
	}
	if info.State != "ready" {
		return pub, crypto.Address{}, fmt.Errorf("device %s key state %q (create it first: %s)", which, info.State,
			map[string]string{"wallet": "seedcreate", "tx": "txprovision"}[which])
	}
	raw, err := hex.DecodeString(info.PubKey)
	if err != nil || len(raw) != 33 {
		return pub, crypto.Address{}, fmt.Errorf("device public key %q is not 33 bytes", info.PubKey)
	}
	copy(pub[:], raw)
	addr := pub.Address()
	if addr.String() != info.Address {
		return pub, addr, fmt.Errorf("device address %s, gno derives %s", info.Address, addr)
	}
	return pub, addr, nil
}

func cmdInfo(args []string) error {
	fs := flag.NewFlagSet("info", flag.ExitOnError)
	commonFlags(fs)
	fs.Parse(args)
	d, err := openDevice()
	if err != nil {
		return err
	}
	defer d.Close()
	which, info, err := deviceKey(d)
	if err != nil {
		return err
	}
	fmt.Printf("device %-7s %s (auth object %s) state %s\n", which, info.KeyID, info.AuthID, info.State)
	if info.State != "ready" {
		return nil
	}
	pub, addr, err := devicePubKey(d)
	if err != nil {
		return err
	}
	fmt.Printf("public key     %X\naddress        %s (gno derivation matches)\n", pub[:], addr)
	gc, _, err := client()
	if err != nil {
		return err
	}
	acc, _, err := gc.QueryAccount(addr)
	if err != nil {
		fmt.Printf("chain %s       no account yet (%v): fund the address first\n", *chainID, err)
		return nil
	}
	fmt.Printf("chain %s  account %d sequence %d balance %s\n", *chainID, acc.AccountNumber, acc.Sequence, acc.Coins)
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func cmdTx(kind string, args []string) error {
	fs := flag.NewFlagSet(kind, flag.ExitOnError)
	commonFlags(fs)
	to := fs.String("to", "", "send: recipient address")
	amount := fs.String("amount", "", "send: amount, e.g. 1000ugnot")
	pkg := fs.String("pkg", "", "call: realm path")
	fn := fs.String("func", "", "call: function name")
	send := fs.String("send", "", "call / addpkg / run: coins sent with the message")
	maxDeposit := fs.String("max-deposit", "", "call / addpkg / run: storage deposit limit")
	dir := fs.String("dir", "", "addpkg: package directory; run: script file or directory")
	pkgPath := fs.String("pkgpath", "", "addpkg: package path, e.g. gno.land/r/name/pkg")
	maxSend := fs.String("max-send", "", "run: coins the script may send out of the account (empty: none)")
	var callArgs multiFlag
	fs.Var(&callArgs, "arg", "call: argument (repeat)")
	txFile := fs.String("tx", "", "sign: unsigned tx JSON (amino), e.g. from gnokey maketx")
	memo := fs.String("memo", "", "memo")
	gasWanted := fs.Int64("gas-wanted", 0, "gas limit (0: simulate and add 30%)")
	gasFee := fs.String("gas-fee", "", "fee (empty: from the chain gas price)")
	broadcast := fs.Bool("broadcast", false, "broadcast after signing")
	out := fs.String("out", "", "signed tx file (default logs/tx/<time>-<kind>.json)")
	offAcc := fs.Int64("offline-account", -1, "sign without the chain: this account number (needs -gas-wanted and -gas-fee; no broadcast)")
	offSeq := fs.Uint64("offline-sequence", 0, "with -offline-account: the sequence")
	fs.Parse(args)
	offline := *offAcc >= 0
	if offline && (*broadcast || *gasWanted == 0 || *gasFee == "") {
		return errors.New("-offline-account needs -gas-wanted and -gas-fee and cannot -broadcast")
	}

	d, err := openDevice()
	if err != nil {
		return err
	}
	defer d.Close()
	pub, addr, err := devicePubKey(d)
	if err != nil {
		return err
	}
	gc, rpc, err := client()
	if err != nil {
		return err
	}

	var tx std.Tx
	switch kind {
	case "send":
		to, err := crypto.AddressFromBech32(*to)
		if err != nil {
			return fmt.Errorf("-to: %w", err)
		}
		coins, err := std.ParseCoins(*amount)
		if err != nil {
			return fmt.Errorf("-amount: %w", err)
		}
		tx.Msgs = []std.Msg{bank.MsgSend{FromAddress: addr, ToAddress: to, Amount: coins}}
	case "call":
		sendCoins, err := std.ParseCoins(*send)
		if err != nil {
			return fmt.Errorf("-send: %w", err)
		}
		dep, err := std.ParseCoins(*maxDeposit)
		if err != nil {
			return fmt.Errorf("-max-deposit: %w", err)
		}
		tx.Msgs = []std.Msg{vm.MsgCall{Caller: addr, Send: sendCoins, MaxDeposit: dep, PkgPath: *pkg, Func: *fn, Args: callArgs}}
	case "addpkg", "run":
		sendCoins, err := std.ParseCoins(*send)
		if err != nil {
			return fmt.Errorf("-send: %w", err)
		}
		dep, err := std.ParseCoins(*maxDeposit)
		if err != nil {
			return fmt.Errorf("-max-deposit: %w", err)
		}
		pkg, err := readPackage(kind, *dir, *pkgPath)
		if err != nil {
			return err
		}
		if kind == "addpkg" {
			tx.Msgs = []std.Msg{vm.MsgAddPackage{Creator: addr, Package: pkg, Send: sendCoins, MaxDeposit: dep}}
		} else {
			ms, err := std.ParseCoins(*maxSend)
			if err != nil {
				return fmt.Errorf("-max-send: %w", err)
			}
			tx.Msgs = []std.Msg{vm.MsgRun{Caller: addr, Package: pkg, Send: sendCoins, MaxDeposit: dep, MaxSend: ms}}
		}
		printPackage(pkg, *dir)
	case "sign":
		bz, err := os.ReadFile(*txFile)
		if err != nil {
			return err
		}
		if err := amino.UnmarshalJSON(bz, &tx); err != nil {
			return fmt.Errorf("%s: %w", *txFile, err)
		}
		tx.Signatures = nil
		if *gasWanted == 0 {
			*gasWanted = tx.Fee.GasWanted
		}
		if *gasFee == "" && tx.Fee.GasFee.IsValid() {
			*gasFee = tx.Fee.GasFee.String()
		}
	}
	if *memo != "" {
		tx.Memo = *memo
	}
	for _, s := range tx.GetSigners() {
		if s != addr {
			return fmt.Errorf("tx signer %s is not the device address %s", s, addr)
		}
	}

	var accNum, accSeq uint64
	if offline {
		accNum, accSeq = uint64(*offAcc), *offSeq
		fmt.Printf("offline        account %d sequence %d (not checked on the chain)\n", accNum, accSeq)
	} else {
		acc, _, err := gc.QueryAccount(addr)
		if err != nil {
			return fmt.Errorf("account %s on %s: %w (fund it first)", addr, *chainID, err)
		}
		accNum, accSeq = acc.AccountNumber, acc.Sequence
	}
	tx.Signatures = []std.Signature{{PubKey: pub}}

	if *gasWanted == 0 {
		tx.Fee = std.NewFee(50_000_000, std.NewCoin("ugnot", 100_000))
		res, err := gc.SimulateResult(&tx)
		if err != nil {
			return fmt.Errorf("simulate: %w", err)
		}
		if res.Error != nil {
			return fmt.Errorf("simulate: the tx would fail: %v %s", res.Error, res.Log)
		}
		*gasWanted = res.GasUsed*13/10 + 10_000
		fmt.Printf("simulated gas  %d, using %d\n", res.GasUsed, *gasWanted)
	}
	var fee std.Coin
	if offline {
		fee, err = std.ParseCoin(*gasFee)
	} else {
		fee, err = feeFor(gc, *gasWanted, *gasFee)
	}
	if err != nil {
		return err
	}
	tx.Fee = std.NewFee(*gasWanted, fee)
	if err := tx.ValidateBasic(); err != nil {
		return fmt.Errorf("tx invalid: %w", err)
	}

	doc := std.SignDoc{
		ChainID: *chainID, AccountNumber: accNum, Sequence: accSeq,
		Fee: tx.Fee, Msgs: tx.Msgs, Memo: tx.Memo,
	}
	payload, err := std.GetSignaturePayloadLegacy(doc)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	if len(payload) > maxPayload {
		return fmt.Errorf("sign payload is %d bytes; the device takes at most %d", len(payload), maxPayload)
	}
	if len(payload) <= 4096 {
		fmt.Printf("sign payload   %d bytes\n%s\n", len(payload), payload)
	} else {
		fmt.Printf("sign payload   %d bytes (not printed)\n", len(payload))
	}
	fmt.Printf("fingerprint    %s  (must match the device screen)\n", fingerprint(digest[:]))
	fmt.Println("approve or reject on the device: USER = next page, hold USER 2 s on the last page = sign, BOOT = reject")

	res, err := d.sign(payload)
	if err != nil {
		return err
	}
	sig, err := checkSignature(res, pub, doc, payload)
	if err != nil {
		return err
	}
	tx.Signatures = []std.Signature{{PubKey: pub, Signature: sig}}
	fmt.Printf("device signed  %d ms; std.VerifySignaturePayload: OK (legacy rendering)\n", res.SignMS)

	path, err := saveTx(&tx, *out, kind)
	if err != nil {
		return err
	}
	fmt.Println("signed tx      ", path)
	if *broadcast {
		return broadcastTx(gc, rpc, &tx)
	}
	return nil
}

// readPackage reads a package the way gnokey does (gno.MustReadMemPackage) or, for run, a
// single script file.
func readPackage(kind, dir, pkgPath string) (pkg *std.MemPackage, err error) {
	if dir == "" {
		return nil, fmt.Errorf("%s: -dir is required", kind)
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s: %v", dir, r)
		}
	}()
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if kind == "addpkg" {
		if pkgPath == "" || !info.IsDir() {
			return nil, errors.New("addpkg: -dir must be the package directory and -pkgpath is required")
		}
		pkg = gno.MustReadMemPackage(dir, pkgPath, gno.MPUserAll)
	} else {
		if info.IsDir() {
			pkg = gno.MustReadMemPackage(dir, "", gno.MPUserProd)
		} else {
			bz, err := os.ReadFile(dir)
			if err != nil {
				return nil, err
			}
			pkg = &std.MemPackage{Files: []*std.MemFile{{Name: info.Name(), Body: string(bz)}}}
		}
		pkg.Name, pkg.Path = "main", ""
	}
	if pkg.IsEmpty() {
		return nil, fmt.Errorf("%s: empty package", dir)
	}
	return pkg, nil
}

// printPackage lists what the device will show for a package, and how to check the hash with
// standard tools on another computer.
func printPackage(pkg *std.MemPackage, dir string) {
	var total int
	var names []string
	for _, f := range pkg.Files {
		fmt.Printf("file           %-24s %6d bytes\n", f.Name, len(f.Body))
		total += len(f.Body)
		names = append(names, f.Name)
	}
	sort.Strings(names)
	h := PackageHash(pkg.Files)
	fmt.Printf("package        %d files, %d bytes\n", len(pkg.Files), total)
	fmt.Printf("package hash   %x  (must match the device screen)\n", h)
	if st, err := os.Stat(dir); err == nil && !st.IsDir() {
		dir = filepath.Dir(dir)
	}
	fmt.Printf("check it on another computer, in a copy of the source:\n  cd %s && LC_ALL=C sha256sum %s | sha256sum\n",
		dir, strings.Join(names, " "))
}

func fingerprint(digest []byte) string {
	return strings.ToUpper(hex.EncodeToString(digest[:4]) + " " + hex.EncodeToString(digest[4:8]))
}

// feeFor returns the given fee, or twice the chain's current minimum for gasWanted.
func feeFor(gc *gnoclient.Client, gasWanted int64, given string) (std.Coin, error) {
	if given != "" {
		return std.ParseCoin(given)
	}
	q, err := gc.Query(gnoclient.QueryCfg{Path: "auth/gasprice"})
	if err != nil {
		return std.Coin{}, fmt.Errorf("gas price: %w", err)
	}
	var gp std.GasPrice
	if err := amino.UnmarshalJSON(q.Response.Data, &gp); err != nil || gp.Gas <= 0 {
		return std.Coin{}, fmt.Errorf("gas price %q: %v", q.Response.Data, err)
	}
	min := (gasWanted*gp.Price.Amount + gp.Gas - 1) / gp.Gas
	return std.NewCoin(gp.Price.Denom, max(2*min, 1)), nil
}

// checkSignature accepts the device answer only if it is for these exact bytes, from the
// expected key, and verifies with the chain's own rules.
func checkSignature(res *signResult, pub secp256k1.PubKeySecp256k1, doc std.SignDoc, payload []byte) ([]byte, error) {
	digest := sha256.Sum256(payload)
	if res.PayloadSHA256 != hex.EncodeToString(digest[:]) {
		return nil, fmt.Errorf("device signed payload %s, sent %x", res.PayloadSHA256, digest)
	}
	if !strings.EqualFold(res.PubKey, hex.EncodeToString(pub[:])) {
		return nil, fmt.Errorf("device answered with key %s", res.PubKey)
	}
	sig, err := hex.DecodeString(res.SigRS)
	if err != nil || len(sig) != 64 {
		return nil, fmt.Errorf("signature %q is not 64-byte R||S", res.SigRS)
	}
	rendering, err := std.VerifySignaturePayload(pub, doc, sig)
	if err != nil {
		return nil, err
	}
	if rendering != std.PayloadRenderingLegacy {
		return nil, fmt.Errorf("std.VerifySignaturePayload: rendering %d, want legacy", rendering)
	}
	if !pub.VerifyBytes(payload, sig) {
		return nil, errors.New("secp256k1 VerifyBytes failed")
	}
	return sig, nil
}

func saveTx(tx *std.Tx, path, kind string) (string, error) {
	if path == "" {
		path = filepath.Join("logs", "tx", fmt.Sprintf("%s-%s.json", time.Now().UTC().Format("20060102T150405Z"), kind))
	}
	bz, err := amino.MarshalJSONIndent(tx, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	return path, os.WriteFile(path, append(bz, '\n'), 0o644)
}

func cmdBroadcast(args []string) error {
	fs := flag.NewFlagSet("broadcast", flag.ExitOnError)
	commonFlags(fs)
	txFile := fs.String("tx", "", "signed tx JSON")
	fs.Parse(args)
	bz, err := os.ReadFile(*txFile)
	if err != nil {
		return err
	}
	var tx std.Tx
	if err := amino.UnmarshalJSON(bz, &tx); err != nil {
		return err
	}
	gc, rpc, err := client()
	if err != nil {
		return err
	}
	return broadcastTx(gc, rpc, &tx)
}

// broadcastTx commits the tx and then checks that the block at the reported height holds
// exactly these tx bytes (the public RPC has no tx index to query by hash).
func broadcastTx(gc *gnoclient.Client, rpc *rpcclient.RPCClient, tx *std.Tx) error {
	bz, err := amino.Marshal(tx)
	if err != nil {
		return err
	}
	res, err := gc.BroadcastTxCommit(tx)
	if res != nil {
		fmt.Printf("tx hash        %X (base64 %s)\nheight         %d\ngas            used %d of %d\n",
			res.Hash, base64.StdEncoding.EncodeToString(res.Hash), res.Height, res.DeliverTx.GasUsed, res.DeliverTx.GasWanted)
		if len(res.DeliverTx.Data) > 0 {
			fmt.Printf("result         %s\n", res.DeliverTx.Data)
		}
	}
	if err != nil {
		return err
	}
	hash := sha256.Sum256(bz)
	if string(hash[:]) != string(res.Hash) {
		return fmt.Errorf("tx hash %X is not SHA-256 of the broadcast bytes %X", res.Hash, hash)
	}
	height := res.Height
	blk, err := rpc.Block(context.Background(), &height)
	if err != nil {
		return fmt.Errorf("block %d: %w", height, err)
	}
	for _, t := range blk.Block.Data.Txs {
		if string(t) == string(bz) {
			fmt.Printf("verified       block %d (%s) contains the signed tx bytes\n", height, blk.Block.Time.UTC().Format(time.RFC3339))
			return nil
		}
	}
	return fmt.Errorf("block %d does not contain the tx", height)
}
