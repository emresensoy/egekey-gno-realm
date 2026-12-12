# EgeKey device registry realm

`gno.land/r/nym-emresensoy013/egekey`: an on-chain registry for EgeKey hardware wallet devices.

The EgeKey hardware wallet is a prototype built on an ESP32-S3 with an NXP SE050 secure element.
- The Gno.land tx key is generated inside the secure element and never leaves it.
- The device parses MsgSend and MsgCall itself, shows every field on its screen, and signs only after a physical button hold.

## Submission on onyx-1

The `.gno` files and `gnomod.toml` in this repository are byte-identical to the package that was submitted. This README is not part of the package.

| | |
|---|---|
| Submit tx | `7C2441DE5CE7024737F812F6F54E793DA29530B6B4048BA7DB226D89348F484A`, block 1799785 |
| Creator | `g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w` |
| Status | inert, waiting for a package approver (`code_submission_policy = "inert"`) |

The device's first hardware-signed tx on onyx-1 is `8EAF6D4AF4B66341B1D536B0AE0A0F6B4B15E935CE685B35EF6E801CE67284AC` (block 1799764), signed by `g14ss7whsl45zulyscd3ucjwjfs690n09030ku4e`.

## API

| Function | Caller | Effect |
|---|---|---|
| `Register(cur, pubKeyHex, owner, label)` | the device, by a direct MsgCall | Adds a `pending` record. The realm checks `bech32("g", RIPEMD160(SHA256(pubkey))) == caller`, so the registered key provably signed the tx. Code realms and MsgRun are refused. |
| `Accept(cur, deviceAddr)` | the named owner | `pending` → `active` |
| `Revoke(cur, deviceAddr)` | the device or the owner | → `revoked`, final |
| `Status`, `OwnerOf`, `PubKeyOf`, `Counts` | anyone | read-only queries |
| `Render` | gnoweb | Dashboard with counts and the latest 50 devices; `:device/<addr>` detail page |

The realm refuses duplicate registrations and re-registration after a revoke.
- Labels are limited to `[A-Za-z0-9 ._-]`, 32 characters at most, and pass through `sanitize.InlineText`.
- The VM has no RIPEMD-160, so `ripemd160.gno` implements it in Gno; it is tested against the official vectors.

**What a registration proves:**
- **Key ownership: yes.** The registered public key signed the tx.
- **Owner consent: yes.** The named owner must `Accept` the device.
- **Hardware attestation: no.** Nothing on chain proves that the key lives in an SE050 or in an EgeKey device.

## Dependencies

- `gno.land/p/nt/avl/v0`
- `gno.land/p/nt/markdown/sanitize/v0`
- `gno.land/p/nt/uassert/v0` (tests only)

The realm has no admin keys, holds no coins and has no upgrade path.

## Tests

```
gno test -v .   # gno v1.8.1: 6/6 PASS
gno lint .
```

On a local gnodev chain (v1.8.1):

| Tx | Gas used | Storage |
|---|---|---|
| addpkg | 37.2M | 24,742 B |
| Register | 10.8M | 3,547 B |
| Accept | 3.9M | 24 B |
| Revoke | 3.9M | 70 B |

These negative cases were refused as expected:
- duplicate Register;
- Accept sent by the device;
- Register with a foreign pubkey;
- a second Revoke;
- Register through MsgRun.

## License

MIT, see [LICENSE](LICENSE).
