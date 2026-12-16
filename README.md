# EgeKey

[![CI](https://github.com/emresensoy/egekey-gno-realm/actions/workflows/ci.yml/badge.svg)](https://github.com/emresensoy/egekey-gno-realm/actions/workflows/ci.yml)

A hardware wallet for Gno.land, built from scratch on an ESP32-S3 with an NXP SE050 secure element.

- The private key is created inside the secure element, or imported into it from a 24-word recovery phrase made on the device. It is never exported.
- The device parses each transaction itself and shows what will be signed on its own screen.
- It signs only after you hold a physical button. There is no blind signing.
- An on-chain registry realm, `realms/egekey`, lets a device publish its key and tie it to an owner address.

Demo video: https://youtu.be/4-ubvST_ZBY (first demo: https://youtu.be/acN46iSnwKQ)

Status: working prototype on the ESER development board (ESP32-S3 + SE050C1). It has signed real transactions on the Gno.land testnet (onyx-1). The realm was submitted on onyx-1 as `gno.land/r/g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w/egekey` (tx `AD701DB6…25E3E2`, block 1831318) It passed the package checks (GPAS) and is live there since 2026-12-13. The same realm is live on mainnet (gnoland-1) at the same path since 2026-12-16 (tx `AA563499…446682`, block 2323858): https://gno.land/r/g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w/egekey

## What works, with evidence

| Feature | Evidence |
|---|---|
| First device-signed tx on onyx-1 (SE-generated tx key, MsgSend) | tx `8EAF6D4AF4B66341B1D536B0AE0A0F6B4B15E935CE685B35EF6E801CE67284AC`, block 1799764 |
| 24-word wallet key in the SE signs a MsgSend | tx `6AF040F2D8FDCC0935308A68CD96E95D9043E7EE97073F9F719E9752A0388951`, block 1828367 |
| Wallet key imported from its 24-word phrase signs a MsgSend (demo video, second ESER board) | tx `0E7482FE0C3D75BD34EE1881A8B8501087FEC6D615BEEDD5E16FFFDDEB8FEB08`, block 1904633 |
| 24-word recovery phrase made on the device (SE TRNG XOR ESP32 RNG) | Same address as gnokey for `m/44'/118'/0'/0/0`; 70 BIP39/BIP32 vectors match gno's own code |
| On-device parsing: MsgSend, MsgCall, MsgRun, MsgAddPackage | Each field, or for packages the file list and a package hash, is shown before approval |
| Package hash you can check yourself | Equals `LC_ALL=C sha256sum <files sorted by name> \| sha256sum` |
| 6-digit PIN, auto-lock after 5 minutes idle, keys blocked after 10 wrong PINs | Tested on hardware: wrong PIN refused, right PIN accepted, auto-lock and lock at boot |
| SE050 attestation of the key, chain checked up to NXP's root certificate | `host/gnoverify -attest -ca host/nxp-ca` and `openssl verify` |
| Parser checked against gno's own encoder | 10,555 payloads (valid, must-reject and mutated) and coverage-guided fuzzing under ASan/UBSan, no failures |

Every signature is checked on the host with gno's `std.VerifySignaturePayload` (`host/gnoverify`, `host/egekeytx`).

## How it is used

1. `egekeytx` on a computer builds a transaction (or reads one made by `gnokey maketx`). It sends the exact sign bytes to the device over USB.
2. The device parses those bytes with a strict canonical parser. It rejects anything it cannot show in full.
3. It shows the message on screen: type, addresses, amounts, function and arguments, fee, memo and chain ID. Packages show their files and hash.
4. You hold the button for 2 seconds on the last page to approve, or press the other button to reject.
5. The SE050 signs the hash computed on the device. `egekeytx` checks the signature and can broadcast it.

```sh
egekeytx info                                            # device addresses and state
egekeytx send -to g1... -amount 1000ugnot -broadcast     # MsgSend
egekeytx call -pkg gno.land/r/... -func Name -arg x      # MsgCall
egekeytx addpkg -dir ./mypkg -pkgpath gno.land/r/me/pkg  # MsgAddPackage
egekeytx run -dir script.gno                             # MsgRun
```

By default `egekeytx` tries several onyx-1 RPC endpoints and uses the healthiest one (`-remote` sets the list). The firmware signs only for the chain IDs in `CONFIG_EGEKEY_TX_CHAINS` (default `onyx-1`).

## The registry realm

`realms/egekey` (MIT license) is a device registry:
- `Register`: a device publishes its public key and names an owner.
- `Accept`: the named owner confirms the device.
- `Revoke`: the device or the owner revokes the record; this is final.
- `Render`: a dashboard in gnoweb.

The realm checks that the published key is the key that signed the transaction. It does not prove that the key is inside a secure element; SE attestation is checked off chain by `gnoverify`. See [realms/egekey/README.md](realms/egekey/README.md).

## Repository

```
firmware/              ESP-IDF v5.3.1 application
  main/                screens, buttons, serial protocol, PIN (pin.c)
  components/
    egekey_se/         the only code that talks to the SE050 (SE050C1 / SE050E2 behind one API)
    gno_tx/            strict amino-JSON sign-doc parser (MsgSend, MsgCall, MsgRun, MsgAddPackage)
    gno_hd/            BIP39 / BIP32 as in gno's crypto/hd
    gno_crypto/        tm2 helpers: compressed key, low-S, bech32 address, sign bytes
    se05x_mw/          ESP32 port of NXP Plug & Trust (the middleware is fetched, not included)
    board/ display/    pin maps, ST7735 / GC9A01 text display, buttons, LED
  test/                host tests and the fuzz harness for the parser
host/
  egekeytx/            build, sign on the device, verify and broadcast transactions (Go, gno libraries)
  gnoverify/           verify device logs and SE050 attestation with gno's official crypto
  nxp-ca/              NXP's public attestation CA certificates
realms/egekey/         the registry realm (MIT)
tools/                 fetch_deps.sh, test_host.sh, flashing and serial helpers
docs/                  design notes, security rules and the full test log
```

## Build and test

```sh
tools/fetch_deps.sh                    # pinned gnolang/gno and NXP plug-and-trust into third_party/
. $IDF_PATH/export.sh                  # ESP-IDF v5.3.1
idf.py -C firmware build               # ESER board, SE050C1
tools/test_host.sh                     # host tests, vectors, sanitizer run and a short fuzz run
```

Board variants are selected with `SDKCONFIG_DEFAULTS` (`firmware/sdkconfig.board.*`).
`firmware/sdkconfig.prod` holds the production security settings: Secure Boot, flash encryption and locked download mode. These settings burn eFuses for good, so the prototype has never been flashed with them.

## Security model, in short

- Keys live in the SE050 and are created there or imported once from the recovery phrase. Signing happens only inside the SE, in an authenticated session. There is no software signing fallback.
- The firmware never touches SE objects other than its own, and never resets the SE to factory state.
- The device signs only what it has parsed and shown, and only after a physical button hold. The hash is computed on the device from the approved bytes.
- The recovery phrase is shown once, when it is made. It cannot be shown again or exported.
- What is not done yet: Secure Boot and flash encryption are configured but not enabled on the prototype, and the PIN is checked by the ESP32 (the product moves it into the SE).

Details: [docs/GNO_INTEGRATION_PLAN.md](docs/GNO_INTEGRATION_PLAN.md).

## License

- `realms/egekey/`: MIT, see [realms/egekey/LICENSE](realms/egekey/LICENSE).
- `host/egekeytx/`: GNO Network General Public License v6 or later, because it uses gno's packages. See [host/egekeytx/LICENSE](host/egekeytx/LICENSE).
- Everything else: source-available, all rights reserved. You may read it, and build and run it to review or test it. See [LICENSE](LICENSE).

Built on [Gno.land](https://gno.land). Third-party sources are not included. `tools/fetch_deps.sh` fetches gnolang/gno (GNO Network GPL; tm2 under Apache-2.0) and NXP Plug & Trust (BSD-3-Clause). The display font is the public-domain X11 6x10 font. The BIP39 word list comes from gno.
