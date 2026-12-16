# EgeKey: Gno.land hardware wallet integration plan

Status: 2026-12-11. Phase 1 (audit), Phase 2 (hardware signing compatibility) and Phase 3 (display)
are done on the real board.
Section 8 gives the real-hardware results: **the SE050C1 signs with secp256k1, and the official gno
code accepts the signatures.**

## 1. Repository audit

### 1.1 Starting point

The working directory (the project directory) was empty. The ESER ESP-IDF firmware that the brief
describes (`components/display/display.c`, `main/Kconfig.projbuild`, SE050 session code) was not
in this directory. The owner then decided to **write the firmware from scratch**. The sources of
truth for the hardware are:

- the EserLink Core Board v1.0 pin map (KiCad netlist of `ESER_PCB.kicad_sch`, 2026-12-11), and
- the owner's test results with an Arduino-core test firmware: flash 16 MB, PSRAM 8 MB, SE050
  ACK at I2C 0x48, ST7735 picture and colours correct. No SE050 command had been sent yet.

So there was no earlier firmware behaviour that this work had to keep. The verified display settings
(SPI mode 0, 16 MHz, COLMOD 0x05, MADCTL 0x00) are the defaults in menuconfig. The pin map said there
was no offset. On 2026-12-12, however, offset 0/0 shifted the picture left and up and left noise in
the rightmost column and the bottom row. So the defaults are now column offset 2 and row offset 1,
and init clears the whole 132x162 controller memory.

### 1.2 Hardware (from the pin map)

| Block | GPIO | Notes |
|---|---|---|
| SE050C1, I2C 0x48 | SDA 8, SCL 9 | 4.7 k pull-ups. ENA and RST_N are tied to 3V3: the MCU cannot reset or power-cycle the SE. |
| ST7735 128x160 | SCLK 12, MOSI 11, CS 39, DC 38, RST 41, BL 40 | Write-only. The SPI bus is shared with LoRa. |
| SX1262 LoRa | NSS 10 (MISO 13) | Not used. NSS is held high so the module stays off the shared bus. |
| USER button | 6 | Active-low, external pull-up and RC filter |
| Status LED | 7 | One WS2812B |
| Relays | 4, 5 | Never driven (pull-downs keep them off) |
| USB | 19/20 | Native USB Serial/JTAG (303A:1001). This is the only console. |

### 1.3 Toolchain and build configuration

- ESP-IDF **v5.3.1**. This is the same version as on the owner's PC. On the server it is in
  `/opt/esp/esp-idf-v5.3.1` with tools in `/opt/esp/tools`.
- Target esp32s3, 16 MB QIO flash, octal PSRAM, 240 MHz. Single-app "large" partition table
  (1.5 MB app). The current image is 0x6A510 bytes (72 % of the partition is free).
- Console on USB Serial/JTAG (`CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG`).
- mbedTLS: RIPEMD-160 and secp256k1 are enabled. They are used for the address and for on-device
  verification only.
- Managed component: `espressif/led_strip` (RMT driver for the WS2812B).

## 2. Architecture

```
firmware/
  main/                main.c: test flow, 5 screens, button and serial commands
                       Kconfig.projbuild: display settings (SPI clock, MADCTL, offsets)
  components/
    board/             board_pins.h (pin map), LoRa NSS high, button, WS2812 status LED
    display/           ST7735 driver, 21 x 16 text with the X11 6x10 font (public domain)
    se05x_mw/          NXP Plug & Trust mini package (BSD-3) + ESP32 port (I2C, timer)
                       Kconfig: secure element variant SE050C1 / SE050E2
    egekey_se/         common secure element API (the only user of the middleware)
    gno_crypto/        tm2 helpers: compress, DER -> R||S, low-S, bech32 address, verify
  test/host_test.c     C helpers checked against official gno vectors
host/gnoverify/        Go verifier built on github.com/gnolang/gno (official tm2 crypto)
tools/
  egekey_bridge.py     runs on the PC with the board: COM port -> RFC 2217 -> SSH tunnel
  egekey_dev.py        runs on the server: flash, monitor, reboot test, verify
  fetch_deps.sh        pinned third_party/gno and third_party/plug-and-trust
  test_host.sh         host tests
```

### 2.1 Secure element layer (`egekey_se`)

- **Session:** this is the plain default session over T=1oI2C (`kSSS_AuthType_None`,
  `kSSS_ConnectionType_Plain`). No authentication object is read or changed. No SCP03 keys are
  used. The firmware never sends a factory reset or a delete.
- **Variant abstraction:** the menuconfig option *EgeKey secure element → variant* chooses the
  middleware applet / version pair. SE050C1 uses `SE05X_C` with `03_XX`. SE050E2 uses `SE050_E`
  with `07_02`. The middleware header `fsl_sss_ftr.h` is generated from `fsl_sss_ftr.h.in` at build
  time. At run time, `egekey_se_open()` reads the applet version. It refuses to continue if the
  major version does not match the build (3 for C1, 7 for E2). The one difference in code so far
  is in reading the object type: applet 3.x reports a generic `EC_KEY_PAIR`, and 7.x reports
  `EC_KEY_PAIR_Secp256k1`. In both cases, the curve ID must also be secp256k1. Both variants
  build.
- **Key object:** the only key is the dedicated test key at **0x45474B01** ("EGK" 0x01). This ID
  is in the user range below the NXP-reserved `0x7FFF0000..`. NXP examples do not use it.
  - The firmware checks the ID before it creates anything. If the ID is absent, it generates the
    key. If the ID holds a persistent secp256k1 key pair, it uses that key. If the ID holds any
    other object, it marks a CONFLICT and does not touch the object.
  - Generation runs inside the SE (`WriteECKey` with no private value). If the secp256k1 curve is
    not yet created in the SE, the middleware creates it once (`CreateECCurve` +
    `SetECCurveParam`). An existing curve is never changed.
  - Policy for the default session (auth object 0):
    - allowed: sign, verify, read (a key pair read returns only the public key), delete
    - denied: import/export, write, regenerate, key agreement, attestation, encrypt and decrypt.
      Derived output is forbidden.
    - This makes the private key non-exportable and prevents an overwrite inside the SE as well.
- **Signing:** the only signing call is `egekey_se_test_key_sign_digest()`. It has no key
  parameter, so it can use only the test key. It sends a 32-byte SHA-256 digest with
  `ECSignatureAlgo SHA_256`, and the SE05x signs that input as a hash without hashing it again.
  The SE returns a DER signature. If the SE fails, signing fails, because the firmware has no
  software signing.

### 2.2 Gno.land rules used (checked in gnolang/gno `a9d308e5`, `tm2/pkg/crypto/secp256k1`)

| Item | tm2 rule | EgeKey |
|---|---|---|
| Public key | 33-byte compressed SEC1 (`PubKeySecp256k1`) | `0x02/0x03 ‖ X` from the SE's `0x04 ‖ X ‖ Y` |
| Address | `bech32("g", RIPEMD160(SHA256(pubkey33)))` | same, computed on the device for display only; the authority is gno's `Address()` in gnoverify |
| Message hash | `VerifyBytes` hashes the message once with SHA-256 | the device hashes once, the SE signs the digest without hashing it again |
| Signature | 64 bytes `R ‖ S`; S above n/2 is rejected | DER → `R ‖ S` (left-padded) → `S := n − S` if S > n/2 |

The Cosmos SDK is not assumed anywhere. The address and the verification come only from the gno
code.

### 2.3 Display (Phase 3)

The 6x10 font gives 21 columns x 16 rows on ESER (26 x 8 on EgeKey BT, section 13).
`display_line()` cuts every row at `DISPLAY_COLS`. Row 0 is the title bar and the last row shows
the button hint. Every screen is a line list; when it is longer than the display, a short press
pages through it before moving to the next screen (the title shows the page, e.g. `1/2`).

1. **Device:** board, MCU revision, cores, flash, PSRAM, IDF and firmware version, boot counter,
   reset reason, overall self test.
2. **Secure el.:** build variant, applet version and config, ECDSA support, secp256k1 curve, free
   persistent memory, object count, test key ID and state.
3. **Address:** Gno.land address (2 rows), compressed public key (4 rows), key ID, persistence.
4. **HW sign:** the fixed message, SHA-256, SE ECDSA time, DER → R‖S, low-S status, run number.
5. **Result:** SE session, key, HW signature, R‖S/low-S, verify, tampered message rejected,
   persistence, ALL PASS / FAILED.

Buttons: a short press of USER shows the next screen. Holding USER for more than 1 s repeats the
signing test. LED colours: blue = busy, green = all passed, red = failure.

### 2.4 USB protocol (test only)

The USB Serial/JTAG console carries ESP-IDF logs and these lines:

- `EGEKEY_TEST {json}`: one line per signing run, with the public key (both forms), address,
  message, digest, DER, R‖S, low-S flag, on-device checks, sign time, boot and run counters.
- `EGEKEY_INFO {json}` and `EGEKEY_OBJECTS [ids]`: SE status and the object IDs that the default
  session can see (IDs only, no contents).
- Commands are `test`, `info` and `reboot`. **No command takes data to sign.** The only message
  the firmware signs is the constant `EgeKey Gno.land hardware signing test v1`.

## 3. Security requirements: how each one is met

| Requirement | Implementation |
|---|---|
| Never export private keys | generated in the SE; export and wrap denied by policy; there is no read path for private data |
| Never overwrite SE objects | an existence check runs before creation; the firmware refuses if the ID exists; policy denies write and regenerate; other IDs are never written |
| Never factory-reset the SE | no such call in the firmware; ENA and RST are hard-wired anyway |
| Never modify auth credentials | plain default session; no UserID, AESKey or ECKey objects and no SCP03 keys |
| Never simulate hardware signing | the only signature comes from `Se05x_API_ECDSASign` |
| No silent software fallback | there is no software signer in the firmware; mbedTLS only *verifies* |
| C1/E2 behind one abstraction | `egekey_se` API + build variant + run-time applet check |
| Test signing only with the test key | the sign API has no key parameter; the message is a constant |
| No sensitive material in logs | there is no auth material; middleware debug logging is off; logs show public data only |
| No blind signing | no command takes data to sign (see 2.4) |

## 4. Build, flash and test

Server (once): `tools/fetch_deps.sh`.

```sh
export IDF_TOOLS_PATH=/opt/esp/tools; . /opt/esp/esp-idf-v5.3.1/export.sh
idf.py -C firmware build                       # SE050C1 (default)
tools/test_host.sh                             # Go self-test + C helpers vs official gno vectors
```

On the PC with the board, run the bridge. It needs an SSH key that the build server accepts
(`--ssh-arg=-i --ssh-arg=<key>`), or `--no-ssh` with the forward added to your own SSH client:

```
python egekey_bridge.py --ssh <user>@<build-server>     # COM7 by default on Windows, port 47217
```

Back on the server, with the IDF environment loaded:

```sh
python tools/egekey_dev.py flash                     # esptool over rfc2217://127.0.0.1:47217
python tools/egekey_dev.py monitor --reset -t 20     # boot log + EGEKEY_TEST
python tools/egekey_dev.py reboot-test -n 2          # persistence across software reboots
python tools/egekey_dev.py verify                    # gnoverify on logs/serial.log
```

Without the bridge (directly on the owner's PC):
`idf.py -p COM7 flash monitor`. Then save the output and run `gnoverify -log file`.

If the ESP32-S3 does not enter download mode by USB reset: hold BOOT, press and release RESET,
then release BOOT.

For SE050E2: select *EgeKey secure element → NXP SE050E2* in menuconfig (or add
`CONFIG_EGEKEY_SE_SE050E2=y`) and rebuild.

## 5. Tests run so far (server, no hardware)

- Firmware builds for SE050C1 and SE050E2 with no warnings in EgeKey code (`-Werror=all`).
- `gnoverify -selftest`: all checks pass on software-signed records. A record with a modified
  message fails.
- `firmware/test/host_test.c`: 64 keys and 64 signatures (half of them with high S) from the
  official gno code. Compression, address, DER → R‖S, low-S and the rejection of malformed DER
  all match the reference (0 failures).
- USB bridge on a virtual serial pair: data passes in both directions (10 KB bulk). Connecting
  does not reset the chip. esptool's HardReset and ClassicReset sequences become the local
  ESP32-S3 USB-JTAG reset sequences.

## 6. Technical limitations and open points

- **secp256k1 on the actual SE050C1 is not yet confirmed.** NXP lists Koblitz curves for SE050C, and
  the middleware supports `EC_NIST_K` for both variants. The first boot shows the answer. If it
  fails, the firmware reports `secp256k1 key generation failed` and does not sign.
- The secp256k1 curve object, once created, stays in the SE. It uses a small amount of persistent
  memory, and other applications can share it.
- The test key's policy allows **delete** for the default session. This lets a developer remove
  the key on purpose. The firmware never deletes it.
- The plain session is unauthenticated, and I2C is not encrypted. Anyone with physical access to
  the board and the default session can ask the SE to sign with the test key. This is acceptable
  for a test key. The production key needs an authenticated session (platform SCP03 and/or a
  UserID or ECKey auth object) and a policy bound to that auth object. See section 7.
- The persistence evidence compares the public key with one stored in ESP32 NVS at creation.
  Erasing the whole flash clears that copy. In that case the result shows `first` again, and the
  key in the SE stays the same.
- ENA and RST_N are hard-wired, so the MCU cannot power-cycle the SE. The reboot test restarts the
  MCU. A real power-cycle test means unplugging USB.
- SE050E2 support is limited to building and to the run-time version check. Behaviour on the
  E2 is untested until that board exists.
- The bridge needs Python and the OpenSSH client on the PC. PuTTY users can run it with
  `--no-ssh` and add the `-R 127.0.0.1:47217:127.0.0.1:47217` forward to their own session.

## 7. Next phase (not started: waits for the hardware results)

The plan for native Gno.land transactions:

1. Receive the unsigned tm2 `StdSignDoc` (amino-JSON sign bytes) over USB.
2. Parse it **on the device**: chain ID, account number, sequence, fee, messages (`bank.MsgSend`,
   `vm.MsgCall`, `vm.MsgAddPackage`, `vm.MsgRun`). Reject anything unknown.
3. Show the fields on the screen and get approval with the USER button (long press = sign, other
   = reject).
4. Hash the bytes that were approved on the device. Sign in the SE with the production key. That
   key is separate from the test key, uses an authenticated session, and has a policy bound to
   the auth object.
5. Return `R ‖ S` (low-S) and the compressed key. Then the host can assemble the `std.Tx` and run
   `gnokey`-compatible broadcasting.

## 8. Real hardware results (ESER board, 2026-12-11)

Access: the board was on the owner's PC as COM7. It was reached through a TCP serial bridge
(`socket://127.0.0.1:4820`, control port 4821), at the owner's request. Flashing used
`EGEKEY_PORT=socket://127.0.0.1:4820 tools/egekey_dev.py flash`, and the control port switched
between download mode and the application. No buttons were pressed.

| Item | Result |
|---|---|
| MCU | ESP32-S3 (QFN56) rev v0.2, 8 MB octal PSRAM (memory test OK), 16 MB flash, QIO |
| Display | `ST7735 ready (MADCTL 0x00, offset 2/1, 16000000 Hz)`. The owner confirmed the screens are readable and correctly aligned at 2/1 (2026-12-12). With offset 0/0, the picture was shifted left and up, with noise in the last column and row. |
| SE050 session | ATR received over T=1oI2C at 0x48, plain session, applet **3.1.1**, config 0x6FFF (ECDSA available) |
| Variant check | applet major 3 matches the SE050C1 build |
| SE state found | 29 objects, 31 184 B free persistent memory. Existing objects (IDs only): `5b7e0001`, `7fff02xx`, `f00000xx`/`f00001xx`. None of them were touched. |
| secp256k1 on SE050C1 | **supported**. The curve is present, and a key pair with curve ID 0x10 (secp256k1) sits at 0x45474B01. |
| Test key | persistent `EC_KEY_PAIR` (type 0x01, applet 3.x generic type) + curve secp256k1 at **0x45474B01** |
| Public key | `025d152c4767b3b37e02b1e21cb477f0611d4a3d260857a25de479f794c4611f38` |
| Gno address | **`g172zpz67eyy4jcsne0psl4nlfvvntmnt55qef47`** (device and gno `Address()` agree) |
| HW ECDSA | 86-87 ms per signature; 72-byte and shorter DER from the SE |
| Low-S | both branches seen on hardware: the SE returned high S (normalized to n − S) in some runs and low S in others |
| On-device verify | PASS in every run; the tampered message was rejected in every run |
| Persistence | the same key across boots 4, 5 and 6 (software restarts) and boot 7 (reset reason `power-on`, after the USB cable was unplugged and plugged back in). The NVS copy of the public key matches (`persist match`). |
| gnoverify (official gnolang/gno `a9d308e5`) | **RESULT: PASS**: 6 records from 4 boots, including the power-on boot. `VerifyBytes` accepts every hardware signature and rejects the flipped-bit message, the extra-byte message, the digest-as-message, the flipped-bit signature and the high-S twin. The address decodes with `AddressFromBech32`. |

Notes:

- **First firmware bug, found and fixed on hardware:** the firmware treated the SE05x
  `TransientIndicator` value 0x01 as "transient", but 0x01 means PERSISTENT and 0x02 means TRANSIENT.
  Because of this, boot 2 reported the key as CONFLICT and did not sign. After the fix, the same
  object was recognised as the test key.
- **Key creation was not logged:** the firmware's first boot, right after the first flash, created
  the key, but nobody captured that boot's log. The evidence that EgeKey created it:
  - before that boot, the ID was absent from all known users;
  - it is the dedicated ID "EGK\x01";
  - the boot counter shows one earlier EgeKey boot;
  - the object has exactly the requested type and curve.
- **Policy not read back:** applet 3.x cannot read object policies back, so the non-export /
  no-write policy is as set at generation, not read from the chip. E2 (7.x) can read attributes.

Raw log: `logs/serial.log`.

## 9. Phase 4 (native transaction signing): status IMPLEMENTED, HARDWARE-VERIFIED, ON-CHAIN on onyx-1

### 9.1 Audit (2026-12-12)

| Item | Finding |
|---|---|
| Gno sources | `third_party/gno` is pinned to **v1.8.1** (`296f29ac`), matching `gno`/`gnokey` v1.8.1 in `the gno install directory`. After the switch from master, gnoverify and the C vectors still PASS, and the hardware log still verifies. |
| Network | onyx-1 RPC answers (height ~1.79 M; node version string `v1.0.0-rc.0`). |
| Accounts (gnokey keybase) | `emresensoy` g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w: acc 8834, seq 1, 98.762 GNOT, namespace `nym-emresensoy013` registered to it. `egekey` g1e44qn5vw2dg7wqxny6wxfthw52zffdepxn7px7: acc 8828, 100 GNOT, a software key. |
| Realm | `realms/egekey` holds only a static `Render`; it is not deployed (`package not found`). |
| Sign payload (v1.8.1 `tm2/pkg/std/doc.go`) | `GetSignaturePayload` = sorted amino JSON of SignDoc with fee `{"amount":[{"amount","denom"}],"gas"}`. `GetSignaturePayloadLegacy` uses fee `{"gas_fee","gas_wanted"}`. `VerifySignaturePayload` (ante handler) accepts **both**. The ante handler hashes the payload with SHA-256 (secp256k1 `VerifyBytes`). |
| Msg JSON | `/bank.MsgSend` keys: amount, from_address, to_address. `/vm.m_call` keys: args (omitted if empty), caller, func, max_deposit, pkg_path, send. Coins render as one string (`"1000ugnot"`, `""` if empty). All numbers are JSON strings. |
| Chain decoding | `.app/simulate` (a read-only public query; it skips signatures by default) accepted a v1.8.1 MsgSend and MsgCall. An empty `max_deposit` is not in the binary tx, so this does not prove the JSON rendering. The first real tx must be a minimal MsgSend. |
| VM crypto (v1.8.1 stdlibs) | `crypto/ed25519`, sha256, keccak256, bn254, bech32 and others. **There is no secp256k1 verify** in the VM. So registry proof of possession = the device key signs a native tx (caller = device address). |
| SE auth (SE050C1, plug-and-trust mini) | UserID sessions exist at the APDU level (`CreateSession`, `VerifySessionUserID`). The sss wrapper needs host crypto, so they are called directly. Platform SCP03 needs host crypto (mbedTLS port). The factory platform SCP03 keys are NXP defaults, so SCP03 with them protects nothing secret. Changing them = changing auth credentials (not allowed without the owner). |

### 9.2 Design

- **Host CLI `host/egekeytx`** (Go, official gno v1.8.1 packages):
  - `prepare send|call`: reads account number and sequence over RPC and builds `std.Tx` + SignDoc.
  - It writes the payload in **legacy** rendering. The current ante accepts it, and older verifiers accept it too.
  - `sign`: sends the payload to the device and waits for the physical approval. It then receives R||S and the public key and checks them with `std.VerifySignaturePayload`. It then attaches `std.Signature`.
  - `broadcast`: sends `BroadcastTxCommit` and prints the hash and the result.
- **Device:** `sign_tx <len>` + raw payload (max 2 KB).
  - The parser accepts exactly one schema: sorted keys, exact key sets, strings only, one msg of type `/bank.MsgSend` or `/vm.m_call`. Strings may hold printable ASCII only, without `"`, `\`, `<`, `>` or `&`, so there is no escape ambiguity.
  - The device re-serialises the parsed fields and must get **the same bytes**. Anything else is rejected: whitespace, duplicate or unknown keys, numbers, other escapes.
  - Checks: chain ID allow-list, the signer equals the device tx-key address, bech32 checksums, one ugnot coin per amount, limits on gas and fee, and pkg_path/func charset.
- **Approval:**
  - The SHA-256 of the received bytes is computed once.
  - The screen shows every field plus an 8-byte fingerprint, which the host also prints.
  - USER short press = next page; USER held 2 s on the last page = approve; BOOT = reject; 60 s timeout = reject.
  - No new input is accepted while a request is pending.
  - The SE signs exactly the digest that was shown.
- **Tx key (needs owner approval):**
  - New secp256k1 key **0x45474B02** (persistent, generated inside the SE).
  - Sign is allowed only to a new UserID auth object **0x45474B10**. Its secret is 16 random bytes made by the ESP32 RNG and stored in NVS.
  - The default session may only read the public key and verify.
  - The test key 0x45474B01 and every existing object stay untouched.
- **Honest limit:** the ESER board has no secure boot and no flash encryption. Anyone with USB access can flash other firmware that reads the UserID secret from NVS and signs. On this board, the UserID binding only stops code paths in the current firmware and other SE sessions from signing. Real protection needs Secure Boot v2 + flash encryption (one-time eFuse burns) and rotated platform SCP03 keys on the SE050E2 production PCB. None of this is done on the dev board.

### 9.3 Blockers

1. Owner approval to provision the new SE objects 0x45474B02 (tx key) and 0x45474B10 (UserID auth object).
2. testnet GNOT for the device tx address: it must be funded once, from `emresensoy` or `egekey`. That is a blockchain transaction, and gnokey keys need their passwords.
3. The chain's payload rendering is only proven by a real tx: the first one will be a minimal MsgSend.

### 9.4 Implemented (2026-12-12)

| Part | Where |
|---|---|
| Sign payload parser + canonical re-serialisation (MsgSend, MsgCall only) | `firmware/components/gno_tx` |
| bech32 address validation | `gno_address_valid` in `firmware/components/gno_crypto` |
| Tx key + UserID session, policy probe | `egekey_se_tx_*` in `firmware/components/egekey_se` |
| Serial commands `txinfo`, `txprovision`, `txprobe`, `sign <hex>`; approval pages; BOOT = reject; screen 6/6 "Tx key" | `firmware/main/main.c` |
| Chain allow-list, fee and gas limits, approval timeout | Kconfig "EgeKey transactions" (default `onyx-1`, 10 GNOT, 100 M gas, 180 s) |
| Host CLI: build, simulate gas, device sign, `std.VerifySignaturePayload`, broadcast, block check | `host/egekeytx` |
| Parser vectors | `egekeytx vectors`, `firmware/test/tx_test.c`, `tools/test_host.sh` |

The device rejects a request before showing it in these cases:
- the payload does not parse;
- the chain ID is not on the allow-list;
- the signer is not the device's tx address;
- the fee or gas is above its limits.

Otherwise it shows every field: message type, recipient or realm/function, every argument (wrapped, never cut), amounts in GNOT and ugnot, fee, gas, memo, chain, account/sequence, and the first 8 bytes of SHA-256(payload). The host prints the same fingerprint. Approval needs the owner to page to the last page and hold USER at least 2 s, with the press starting on that page. Before signing, the device hashes the bytes again and compares the result with the digest it showed.

Rules for the UserID auth object:
- it must be written with INS_AUTH_OBJECT (`kSE05x_AttestationType_AUTH`);
- without that flag the SE050C1 answers SW 6985 and creates nothing (seen on hardware, first attempt).

### 9.5 Host results (simulated / software, no device)

- `tools/test_host.sh`: 10 448 payloads.
  - The 400 valid payloads made by gno are all accepted.
  - The 48 payloads that gno can produce but EgeKey must refuse are all rejected: escapes, `<>&`, non-ASCII, other denominations, multi-coin, zero fee, MsgRun, MsgAddPackage, two messages, `/p/` calls, bad function names, more than 8 arguments, over-long text, the current fee rendering, and over 2 KB.
  - Of 10 000 random mutations, 2 849 are accepted. For each accepted payload, the fields the device would display rebuild **exactly** the same bytes through gno's `GetSignaturePayloadLegacy`.
  - RESULT: PASS.
- The firmware builds for both SE050C1 and SE050E2.

### 9.6 Hardware results (ESER board, SE050C1, 2026-12-12)

| Check | Result |
|---|---|
| `txprovision` approved on the device (USER hold) | UserID 0x45474B10 created, then key 0x45474B02 generated in the SE |
| Tx key public key | `031b556d18565c2c8f2d36dabedb9788222a11e15ef382612b82a73477309c1f35` |
| Tx address (device, re-derived by egekeytx with gno) | `g14ss7whsl45zulyscd3ucjwjfs690n09030ku4e` |
| Default session ECDSASign with the tx key | refused, SW **6986** |
| UserID session with a wrong value | refused, SW **6985** |
| UserID session with the stored value | opens, SW 9000 |
| Existing objects | unchanged; list now also has 45474b02 and 45474b10 (31 objects) |
| Test key 0x45474B01 | still present, persistence `match` |

Not done yet:
- a real hardware-signed transaction on onyx-1;
- a capture of the approval screen.

Two things block this. The tx address must be funded from the faucet, and the onyx RPC answered HTTP 502 at the time of writing.

### 9.7 First hardware-signed transaction on onyx-1 (2026-12-12)

Command: `egekeytx send -to g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w -amount 1000ugnot -broadcast`

| Item | Value |
|---|---|
| Signer | `g14ss7whsl45zulyscd3ucjwjfs690n09030ku4e` (SE key 0x45474B02, UserID session); account 8866, sequence 0 |
| Message | MsgSend of 1000 ugnot to `g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w` |
| Fee | 2446 ugnot; gas wanted 1 222 766 (simulated 932 897 × 1.3 + 10 000) |
| Device screen fingerprint | `80A0F315 A349FE8F`; the owner checked it and approved by holding USER for 2 s |
| Signature | SE ECDSA in 164 ms; `std.VerifySignaturePayload`: OK (legacy fee rendering) |
| Tx hash | `8EAF6D4AF4B66341B1D536B0AE0A0F6B4B15E935CE685B35EF6E801CE67284AC` |
| Inclusion | block 1 799 764 (2026-12-12T06:13:24Z); gas used 933 537; the block holds the exact signed tx bytes |
| After | account sequence 1; balance 205 000 000 → 204 996 554 ugnot (amount + fee) |

Signed tx saved at `logs/tx/20261212T061326Z-send.json`.

## 10. Phase 5 (Device Registry realm): status IMPLEMENTED, LOCAL-CHAIN TESTED, LIVE on onyx-1 (address path, 2026-12-13)

Realm `gno.land/r/nym-emresensoy013/egekey`, source `realms/egekey/`:

| File | Content |
|---|---|
| `registry.gno` | state and `Register`, `Accept`, `Revoke`, `Status`, `OwnerOf`, `PubKeyOf`, `Counts` |
| `ripemd160.gno` | RIPEMD-160 in Gno (the VM stdlib has none) |
| `egekey.gno` | `Render`: dashboard and `:device/<addr>` pages |
| `*_test.gno` | tests |

### 10.1 Design

- **Proof of key ownership** comes from native tx authentication, with no extra signature scheme. The VM cannot verify secp256k1, so the realm relies on the transaction itself:
  - `Register(pubKeyHex, owner, label)` only accepts `cur.Previous().IsUserCall()`, a direct MsgCall. The caller address is therefore the address of the key that signed the transaction.
  - The realm also checks `bech32("g", RIPEMD160(SHA256(pubkey))) == caller`. The published public key is therefore provably the signer's.
  - Code realms and MsgRun scripts are refused.
  - On EgeKey, the device signs `Register` after the owner approves it on the screen; every argument is shown.
- **Owner consent:**
  - The device names an owner and the record starts as `pending`.
  - Only that owner can `Accept` it, which makes it `active`.
- **Revocation:** the device or the owner can `Revoke`, and `revoked` is final.
- **Replay and duplicates:**
  - The chain blocks tx replay through the account sequence and the chain ID in the sign doc.
  - Each device address can register only once, and the states move one way only. Old actions therefore cannot be applied again, and a revoked device cannot return.
- **Not hardware attestation.** The realm and the dashboard say so. Nothing on chain shows that the key lives in an SE050, or in an EgeKey at all. SE attestation (SE050 `ReadObject_W_Attst` with the NXP attestation key) is future work.
- **Spam:** anyone with a funded key can register a pending device that names any owner. It costs the registrant gas and storage deposit, shows as `pending`, and the named owner can `Revoke` it.
- **Render:**
  - The dashboard shows counts and the latest 50 registrations, with labels passed through `sanitize.InlineText`.
  - Labels are restricted to `[A-Za-z0-9 ._-]`, 32 characters at most.
  - Unknown paths render "Unknown device".

### 10.2 Tests (`gno test`, gno v1.8.1): 6/6 PASS, `gno lint` clean

| Test | What it checks |
|---|---|
| RIPEMD-160 | 8 official vectors |
| Pubkey to address | the real EgeKey tx key and test key against their device addresses; wrong key, upper case, short and uncompressed keys are rejected |
| Lifecycle | register; duplicate refused; accept by a non-owner or by the device refused; accept; second accept refused; revoke by a stranger refused; revoke by the device; double revoke refused; re-register after revoke refused; owner revokes a pending device; counts |
| Rejects | foreign pubkey, invalid owner, owner equal to the device, empty, long or markdown/pipe labels, unknown device |
| Code realms | a proxy realm cannot register or revoke |
| Render | counts, the no-attestation statement, device page, unknown path |

## 11. Phase 6 (testing and deployment)

### 11.1 Local chain simulation (gnodev v1.8.1, chain `dev`, in-memory)

Software test keys only (the public gnodev `test1` key and a throwaway key); no EgeKey key.

| Transaction | Result | Gas used | Storage |
|---|---|---|---|
| addpkg `gno.land/r/nym-emresensoy013/egekey` | OK | 37 238 627 | +24 742 B, deposit 2.4742 GNOT |
| Register (device) | OK | 10 838 291 | +3 547 B, 0.3547 GNOT |
| Register again | refused "device already registered" | 2 530 632 | - |
| Accept by the device | refused "only the device owner can accept it" | 2 743 188 | - |
| Accept (owner) | OK | 3 918 048 | +24 B |
| Register by the owner with the device's pubkey | refused "public key does not belong to the caller address" | 9 147 607 | - |
| Revoke (owner) | OK | 3 920 610 | +70 B |
| Revoke again | refused "device is already revoked" | 2 747 559 | - |
| Register through `maketx run` (MsgRun) | refused "must be called directly by a user transaction (MsgCall)" | - | - |

Gnoweb rendered the dashboard and the device page (HTTP 200).

On onyx-1 the gas price was 1 ugnot per 1000 gas on 2026-12-12 (`auth/gasprice`). Deployment gas therefore costs about 0.04 GNOT. The storage deposit depends on the chain's storage price parameter and must be checked before deployment.

### 11.2 Onyx deployment: SUBMITTED, INERT (owner approved and broadcast it on 2026-12-12)

The command runs from the owner's terminal, because the gnokey key has a password:

```
gnokey maketx addpkg -pkgdir realms/egekey \
  -pkgpath gno.land/r/nym-emresensoy013/egekey -gas-fee 100000ugnot -gas-wanted 60000000 \
  -max-deposit 5000000ugnot -broadcast -chainid onyx-1 \
  -remote https://rpc.onyx.testnets.gno.land:443 emresensoy
```

After deployment, check:
- `https://onyx.testnets.gno.land/r/nym-emresensoy013/egekey`;
- that the tx hash appears in the block reported by gnokey.

Then the device registers itself with a hardware-signed call:
`egekeytx call -pkg gno.land/r/nym-emresensoy013/egekey -func Register -arg <tx pubkey hex> -arg <owner> -arg "ESER prototype" -max-deposit 1000000ugnot -broadcast`.
The owner then calls `Accept` with gnokey.


**Result (2026-12-12):** the owner approved the deployment and ran the command above.
- Tx `7C2441DE5CE7024737F812F6F54E793DA29530B6B4048BA7DB226D89348F484A` succeeded in block 1 799 785 (06:14:40Z), using 34 057 218 gas. The block holds that tx.
- onyx-1 runs `code_submission_policy = "inert"`. A successful `addpkg` only parks the package.
  - `vm/qpkgmeta_json` returns `status "inert"` with "waiting for a package approver to enable it".
  - The package is not importable or callable yet, gnoweb returns 404, and no storage deposit has been taken.
- One of the chain's `pkg_approvers` (`params/vm:p:pkg_approvers`, 7 addresses) must send `MsgEnablePackage`. The creator can withdraw the submission with `MsgRejectPackage`.
- After enablement, check gnoweb and `Counts()`, then run the device `Register`.

### 11.3 Mainnet procedure (planned)

1. Hardware:
   - Use the SE050E2 production PCB (EgeKey BT, section 13).
   - Burn Secure Boot v2 and flash encryption eFuses.
   - Rotate the SE platform SCP03 keys and run the firmware with platform SCP.
   - Use a limited UserID attempt counter.
   - This hardware is not available on the ESER dev board.
2. Firmware:
   - Set `CONFIG_EGEKEY_SE_SE050E2=y`.
   - Add the mainnet chain ID to `CONFIG_EGEKEY_TX_CHAINS` only for that build.
   - Review the fee and gas limits.
3. Provision on the device:
   - Run `txprovision` and approve on the device.
   - Record the public key and address from `txinfo`.
   - Run `txprobe`.
4. Realm:
   - Re-run `gno test`, `gno lint` and a gnodev deployment against the mainnet gno version.
   - Have the realm reviewed against `docs/resources/gno-security-guide.md`.
5. Deploy from the owner's key after explicit approval. Check the chain's `code_submission_policy`: under "inert" a package approver must enable the package. Verify on gnoweb and in the block.
6. First device action: a hardware-signed `Register`, verified with egekeytx (`std.VerifySignaturePayload`) and in the block. Then the owner's `Accept`.

### 11.4 Hackathon mainnet deployment of the realm: LIVE on gnoland-1 (2026-12-16)

The Gnome Tavern hackathon requires the build on Gno.land mainnet (`gnoland-1`, RPC
`https://rpc.gno.land:443`) by 2026-12-18 01:00 UTC, deployed with the key that deployed it
on testnet (`g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w`). This is the realm only. The device
production steps of 11.3 are not part of it, and the firmware still signs only for `onyx-1`.

- Owner decision (2026-12-13): the mainnet path is address-based, so no name registration is
  needed: `gno.land/r/g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w/egekey`. The keeper replaces
  `module` in `gnomod.toml` with the deployed path, so the source is unchanged.
- The package now also holds `README.md` and `LICENSE` (MIT); gnokey includes `.md` and
  `LICENSE` files in a package.
- Checked on mainnet (2026-12-13, block ~2.26 M): `gno = "0.9"` as in `r/sys/users`; the
  `chain` and `chain/runtime` stdlibs exist; `p/nt/avl/v0`, `p/nt/markdown/sanitize/v0` and
  `p/nt/uassert/v0` exist. `code_submission_policy` is "inert" there too, so a package approver
  must enable the package.
- The deployer's mainnet balance is 0. Hackathon GNOT is sent only to builds that passed
  GPAS on testnet; the second and last batch goes to builds passing by 2026-12-16 01:00 UTC.
- The onyx GPAS checker's last pass was 2026-12-12 05:11Z, an hour before our submission; it
  does not know the package yet.
- Second onyx submission at the address-based path (owner approved, 2026-12-13): every
  package GPAS lists is address-based, and the testnet and mainnet paths should match. The owner
  ran `gnokey maketx addpkg -pkgdir realms/egekey -pkgpath
  gno.land/r/g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w/egekey -gas-fee 100000ugnot -gas-wanted
  60000000 -max-deposit 5000000ugnot -chainid onyx-1 -remote https://onyx.rpc.onbloc.xyz:443`.
  - Tx `AD701DB697783647C74C873C014775618690D17DC1992DE0F2BDC0631925E3E2`, block 1831318, gas
    used 30 522 226, no error (checked with `/tx` on Onbloc).
  - `vm/qpkgmeta_json`: `status "inert"`, `pending: true`, "waiting for a package approver to
    enable it". The package is the 8 files of `realms/egekey`, including README.md and LICENSE.
  - The GPAS page does not know it yet (last pass still 2026-12-12T05:11:28Z).
  - The first submission (`nym-emresensoy013`) stays inert.
- Result (2026-12-13): the onyx GPAS stalled from 2026-12-12 05:11 UTC to 2026-12-13 18:45 UTC.
  After it resumed it gave the address-path package the verdict `passed` at 18:49:06 UTC. Every
  package passed after about 18:45 then stayed inert for about two hours (reported in Discord);
  ours became `live` by 20:45 UTC. The storage deposit taken was 2.5709 GNOT
  (92087774ugnot -> 89516874ugnot). `vm/qrender` of the realm returns the dashboard
  ("No devices registered yet.").
- Mainnet deployment needs the owner's explicit approval and runs from the owner's terminal:

```
gnokey maketx addpkg -pkgdir realms/egekey \
  -pkgpath gno.land/r/g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w/egekey \
  -gas-fee 100000ugnot -gas-wanted 60000000 -max-deposit 5000000ugnot \
  -broadcast -chainid gnoland-1 -remote https://rpc.gno.land:443 emresensoy
```

- Result (2026-12-16): the deployer received 50 GNOT in the second hackathon batch (seen
  10:07 UTC). Mainnet runs gno v1.9.0; `gno lint` and `gno test` (6/6) pass with v1.9.0, and
  the owner deployed with a gnokey built from the v1.9.0 tag (owner approved and ran it).
  - Tx `AA5634990B1BAEA53EF960DCFC28DDA49A48499A5B826522745A742603446682`
    (base64 `qlY0mQsbrqU++WDc/CjdpJpISZpbgmUidFp0JgNEZoI=`), block 2323858, gas used
    30 573 648, no error (checked with `/tx` on rpc.gno.land).
  - GPAS (mainnet, automatic mode) gave the verdict `passed` at 10:25:52 UTC. `vm/qpkgmeta_json`
    stayed `inert` / `pending` until the package was enabled; `live` when checked at 11:27 UTC.
  - Fee 0.1 GNOT, storage deposit 2.5709 GNOT (49900000ugnot -> 47329100ugnot).
  - The 8 files match `realms/egekey` (package hash 6258a4ed...5a232); the four main files
    read back with `vm/qfile` are byte-identical. `vm/qrender` returns the dashboard and
    gnoweb answers 200 at https://gno.land/r/g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w/egekey.

## 12. Optional AHT20 sensor (2026-12-12): IMPLEMENTED, HARDWARE-VERIFIED

- The board component owns the shared I2C bus (`board_i2c_bus()`, GPIO8 SDA / GPIO9 SCL). The SE050 (0x48) and the AHT20 (0x38) are devices on it.
- `components/aht20` handles probe, calibration, and measurement with a CRC-8 check.
- It is read only from the main task, so it never interleaves with an SE050 T=1 exchange.
- The firmware adds screen 7/7 "Sensor" (refreshed every 2 s while shown) and the serial command `env`, which prints `EGEKEY_ENV {...}`.
- If the sensor is missing, the firmware reports it on `env`, hides the Sensor screen and continues to work normally.
- Hardware result on the second ESER board (SE050C1, MAC b8:1f:3f:a4:56:1c):
  - `EGEKEY_ENV {"present":true,"temp_c":25.14,"rh_pct":51.05}`
  - the SE self test still passes; on this board the test key is `g172kvhcyk0rkyszj9thf68cylkzjt50jqwqxqg8`.
- Product note: put the SE050 on its own I2C bus. Without platform SCP03, a shared bus exposes the SE traffic in clear.

## 13. EgeKey BT production board (2026-12-13): FIRMWARE BUILDS, ESER REGRESSION VERIFIED, NO BT BOARD YET

Source: `EGEKEY_BT.kicad_sch` (rev 0.1, 2026-11-17, Ege Robotics), netlist read from the file.

| Part | Connection | Firmware |
|---|---|---|
| U1 ESP32-S3-MINI-1-N8 | 8 MB quad flash, no PSRAM | `CONFIG_ESPTOOLPY_FLASHSIZE_8MB`, PSRAM off |
| U4 SE050E2 | IO8 SDA, IO9 SCL, 4.7 k pull-ups, ENA / RST_N to 3V3 | `CONFIG_EGEKEY_SE_SE050E2` |
| SW1 | IO1 to GND | "OK": next page, hold to approve |
| D1 LED | IO2, 1 k, active-high | on while busy or waiting for the user |
| USB-C | native USB (USBLC6 ESD), AP2112K-3.3 | console and test protocol as on ESER |
| UART0, EN, BOOT | test points TP3-TP6 | not used at run time |

The schematic has no display and one button. Without a display the device cannot show what it
signs, so transaction signing on that board would be blind signing. The owner decided on
2026-12-13 to add a display and a second button. Until the schematic has them, the firmware
uses these proposed pins:

| Signal | GPIO | Note |
|---|---|---|
| TFT SCLK / MOSI | IO12 / IO11 | SPI2, no MISO |
| TFT CS / DC / RST | IO10 / IO13 / IO14 | CS with 10 k pull-up |
| TFT BL | IO21 | N-MOSFET, gate pull-down |
| SW2 "NO" | IO4 | to GND, reject |

Display: ST7735S 0.96" 160x80 in landscape, 26 x 8 text. Defaults (MADCTL 0xA8, BGR, INVON,
offset column 1 / row 26) are the usual values for these panels and must be checked on the
first board. All of them are menuconfig options (*EgeKey display*). The approval screen shows
5 lines per page plus the two control rows; a MsgSend takes about 5 pages.

Board selection: menu *EgeKey board* (`CONFIG_EGEKEY_BOARD_ESER` / `CONFIG_EGEKEY_BOARD_EGEKEY_BT`).
Pins are in `components/board/include/board_pins.h`. Build:

```
idf.py -B build-egekey_bt -D SDKCONFIG=build-egekey_bt/sdkconfig \
       -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.board.egekey_bt" build
```

Status (2026-12-13):
- ESER build (SE050C1): OK, no warnings, 0x6f130 bytes.
- EgeKey BT build (SE050E2, 8 MB, no PSRAM): OK, no warnings, 0x673e0 bytes.
- `tools/test_host.sh`: PASS.
- ESER board (second board, SE050C1, MAC b8:1f:3f:a4:56:1c), flashed 2026-12-13: boot self test
  PASS (sign 86 ms, verify PASS, tamper rejected, persistence match), SE objects unchanged (28),
  AHT20 read OK, gnoverify PASS on this board's records. The owner checked the paged screens on
  the display: all correct.
- Not run: anything on an EgeKey BT board (none assembled yet).

## 14. Production security configuration (2026-12-13): WRITTEN AND BUILT, NEVER FLASHED

Owner rule (2026-12-13): no permanent change to the ESP32-S3 or the SE050. No eFuse burns, no
SE key rotation, no change to SE credentials, policies or lifecycle. `firmware/sdkconfig.prod`
therefore exists only as a file and a build.

Build (on top of the EgeKey BT board file):

```
idf.py -B build-prod -D SDKCONFIG=build-prod/sdkconfig \
       -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.board.egekey_bt;sdkconfig.prod" build
```

| Setting | Value | What the first boot would burn |
|---|---|---|
| Secure Boot v2 | RSA-3072, binaries signed outside the build (offline key, `espsecure.py sign_data`) | key digest, JTAG / ROM BASIC disable |
| Flash encryption | XTS-AES-256, release mode, no UART encrypt/decrypt | 2 key blocks, DIS_USB_JTAG and related |
| ROM download mode | secure mode (permanent disable waits for signed in-app updates) | ENABLE_SECURITY_DOWNLOAD |
| NVS encryption | HMAC scheme, eFuse key block 5 (protects the UserID secret) | HMAC key, generated on the device |
| Panic | silent reboot (no register dump on USB) | none |
| Logs | WARN | none |
| Partition table | offset 0x10000 (bootloader is 0x9000 bytes) | none |

Result: build OK; bootloader 0x9000 bytes, app 0x60000 bytes (74 % free). The bootloader and
app are unsigned on purpose.

Guard: `tools/egekey_dev.py flash` reads `build/config/sdkconfig.h` and refuses a build with
`CONFIG_SECURE_BOOT`, `CONFIG_SECURE_FLASH_ENC_ENABLED`, `CONFIG_SECURE_DISABLE_ROM_DL_MODE`,
`CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE` or `CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC`. Checked by
reading only: the prod build hits 4 of them, the ESER build none. The tool flashes
`firmware/build` unless `--build DIR` names another build; the same check applies to it.

Open points:
- Development features are compiled out in the prod build (`# CONFIG_EGEKEY_DEV_TOOLS is not
  set`, menu *EgeKey build*): no test key creation or use, no boot self test or EGEKEY_TEST, no
  `test` / `txprobe` commands, no Address / HW sign / Result screens. The Device screen's self
  test then means: SE session up and the transaction key ready or not yet provisioned. Checked:
  the prod binary contains no test-key code or strings (`nm`, `strings`); all three builds
  (ESER, EgeKey BT, prod) have no warnings.
  On hardware (2026-12-13, ESER board, ESER pins + SE050C1 with only the dev tools off, no
  security options): test key not read or used, SE object count unchanged (28), `test` /
  `txprobe` answer "not in this build", `sign` without a transaction key is rejected, the owner
  saw the 4 screens (Device, Secure el., Tx key, Sensor) correctly. The normal ESER build was
  flashed back afterwards: boot self test PASS, test key persistence match.
- Signing key ceremony (offline RSA-3072 key, its backup, who signs) is the owner's decision.
- Anti-rollback (`CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK`) is left out: it burns eFuses at every
  security version bump.

## 15. SE050 attestation (2026-12-13): IMPLEMENTED, HARDWARE-VERIFIED on SE050C1, CHAIN TO NXP ROOT VERIFIED

What it proves, and what it does not: an attested read is a statement signed by NXP's factory
attestation key inside the chip. It shows that the attested EgeKey key exists in this SE050, was
generated inside it (origin INTERNAL), and has the listed policy (no export, no write). It does
not prove that the ESP32 firmware is honest; that needs Secure Boot (section 14). This is
separate from proof of key ownership (a signature by the key itself, sections 8-9).

Firmware (read-only: nothing is created or changed in the SE):
- `egekey_se_attest_key()`: ReadObject with INS_ATTEST on 0x45474B02 (tx key) or 0x45474B01
  (test key, development builds only), attestation key 0xF0000012, ECDSA SHA-256, 16-byte host
  nonce. Applet 3.x uses `Se05x_API_ReadObject_W_Attst`, applet 7.x `_V2`.
- `egekey_se_attest_cert()`: reads certificate object 0xF0000013 (ReadSize, 256-byte chunks).
- Serial: `attest <tx|test> <32 hex nonce>` prints `EGEKEY_ATTEST {...}` and
  `EGEKEY_ATTEST_CERT {...}`. No button approval: the output is public data (public key,
  attributes, chip ID).

Host: `gnoverify -attest -log <log> -nonce <hex> [-ca <dir>]` (`host/gnoverify/attest.go`).

Hardware result (second ESER board, SE050C1 applet 3.1.1, test key; log
`logs/attest/20261213-eser2-testkey.log`, certificate `logs/attest/eser2-nxp-attest-cert-f0000013.der`):
- Certificate: X.509, 465 bytes (object is 467 bytes, 2 trailing zero bytes), P-256,
  `CN=Attest-040050015DBB5EA65642C10419533A1F7280, OU=Plug and Trust, O=NXP`, issued by
  `CN=NXP Intermediate-AttestationCAvE206`, valid 2021-01-19 .. 2033-01-16.
- Signature over data || attributes || timestamp || freshness || chip ID (135 bytes): PASS;
  a flipped bit is rejected.
- Freshness equals the host nonce: PASS; a different expected nonce fails.
- Attested key gives the device address `g172kvhcyk0rkyszj9thf68cylkzjt50jqwqxqg8`: PASS.
- Attributes: object 0x45474B01, EC key pair, not an auth object, origin INTERNAL, policy for
  all sessions SIGN|VERIFY|READ|DELETE (no IMPORT_EXPORT, no WRITE): PASS.
- Certificate subject and serial carry the chip ID 040050015DBB5EA65642C10419533A1F7280: PASS.
- SE object count unchanged (28).
- Chain: `Attest-0400…7280 <- NXP Intermediate-AttestationCAvE206 <- NXP RootCAvE506`
  verified by `gnoverify -attest -ca host/nxp-ca` (the chain must end at a self-signed root;
  with only the intermediate it fails) and independently by `openssl verify`. CA certificates,
  source and fingerprints: `host/nxp-ca/README.md` (from the links in NXP AN12436 §3.11.3).

Wallet key, 2026-12-13 (the ESER board now on the bridge; chip ID 040050015DBB5EA65642C10419533A1F7280,
the same chip as above): `attest wallet <random nonce>`, log
`logs/attest/20261213T132738Z-eser-wallet.log`. `gnoverify -attest -ca host/nxp-ca`: RESULT PASS.
- Signature over the 144 signed bytes, nonce freshness, and the chain to NXP RootCAvE506: PASS.
- The attested key gives `g1c0gwgdcttwqd6dlslskqmnxwjzs46k5wx7ysxc`, the wallet address that
  signed the onyx-1 MsgSend in tx 6AF040F2...0388951.
- Object 0x45474B03, EC key pair, origin EXTERNAL. This is expected: the key is derived from the
  recovery phrase and imported. Policy for the UserID session 0x45474B10:
  SIGN|VERIFY|READ|DELETE. Policy for other sessions: VERIFY|READ|DELETE. Neither has
  IMPORT_EXPORT or WRITE.
- `attest tx` on this board returns `ESP_ERR_NOT_FOUND` ("no key at 0x45474B02"). The tx key is
  on the first ESER board, so this is expected.

Not done yet:
- Revocation: AN12436 §3.11.5.1 says some intermediates are revoked (crossed out in the PDF);
  the text extraction does not show strike-through, so vE206's status was not checked there,
  and no CRL is checked.
- The transaction key 0x45474B02 (first ESER board) has not been attested yet.
- SE050E2 (applet 7.x): the firmware call builds; the verifier does not yet implement the 7.x
  signed-data layout.


## 16. Recovery phrase (BIP39) and product direction (2026-12-13)

Owner decisions (2026-12-13):
- Backup: a 24-word BIP39 recovery phrase, compatible with gnokey / Adena
  (`m/44'/118'/account'/0/index`). Entropy from the SE TRNG XOR the ESP32 RNG, made on the
  device, shown once on the device. The factory never makes or sees it.
- The entropy is stored in the SE (readable only in the UserID session), so the device can
  derive further accounts and show the words again after on-device approval.
- Form factor: wristwatch, 1.22" round touch display (supersedes the 0.96" 160x80 plan of
  section 13 for the product; the EgeKey BT pins there are provisional).

Consequences recorded for later work:
- The SE050 cannot do BIP32 (no EC scalar addition on stored keys). The key is derived once on
  the ESP32, imported into the SE (sign-only policy, UserID session) and all intermediates are
  wiped. Attestation then shows origin EXTERNAL: it proves the key is in the SE and cannot be
  exported, not that it was born there. Signing stays in the SE only.
- The existing SE-born transaction key 0x45474B02 is not touched; imported keys get new IDs.

Implemented so far (no SE change):
- `components/gno_hd`: BIP39 (entropy -> 24 words, word lookup, mnemonic), PBKDF2-HMAC-SHA512
  seed, BIP32 derivation identical to gno's `hd.DerivePrivateKeyForPath` (including its
  `addScalars` without the IL >= n check), public key for checking the SE after import. Secret
  buffers are wiped with `mbedtls_platform_zeroize`. Word list generated from gno's
  `bip39/wordlist.go` by `tools/gen_bip39_words.py` (CRC32 c1dbd296 checked).
- Vectors: `gnoverify -hdvectors` (official gno bip39 + hd, cross-checked with gnokey's
  in-memory keybase `CreateAccount`): 70 vectors incl. the BIP39 all-zero / "TREZOR" vector,
  passphrases, accounts 0-2, indices 0-4. `firmware/test/hd_test.c` (host, ESP-IDF mbedTLS
  built for the host): 70/70 PASS, plus negative checks. Part of `tools/test_host.sh`.
- Device (ESER, development build, `hdtest`): public all-zero test entropy gives
  `g1r5v5srda7xfth3hn2s26txvrcrntldjughmckm`, the gnokey address; derivation 368 ms.

Next (needs owner approval before running on a board, because it creates SE objects):
SE import of the derived key and storage of the entropy as a UserID-protected binary object;
then the onboarding UI (show words, confirm words) on the new display.

Prototype platform chosen by the owner (2026-12-13): Waveshare ESP32-S3-Touch-LCD-1.28 (touch
variant). Pins below are read from the Waveshare schematic (Rev3,
`docs/hw/ESP32-S3-Touch-LCD-1.28-Sch.pdf`, from files.waveshare.com, linked by the wiki):
- ESP32-S3R2 (2 MB quad PSRAM), 16 MB flash, USB-C through a CH343P USB-UART bridge
  (UART0 GPIO43/44, auto download via DTR/RTS). Native USB GPIO19/20 only on an unfitted header.
- LCD GC9A01A 240x240 SPI: CLK 10, MOSI 11, MISO 12, CS 9, DC 8, RST 14, backlight 2 (MOSFET).
- Touch CST816S on I2C1 SDA 6 / SCL 7, INT 5, RST 13.
- IMU QMI8658A on the same I2C1 bus, SA0 to GND, INT1 4, INT2 3. The MOSFET outputs on GPIO4/5
  in the wiki are not fitted (Q3/Q4 and R19/R20 marked NC), so GPIO4/5 are the interrupts.
- Battery: MX1.25 LiPo connector, ETA6098 charger, MP1605 buck, battery ADC GPIO1 (200k/100k).
- Keys: BOOT (GPIO0) and RESET only.
- SH1.0 12-pin connector P2: 1 GND, 2 VSYS, 3 RESET, 4 GPIO0, 5 GND, 6 3V3, 7 GPIO15, 8 GPIO16,
  9 GPIO17, 10 GPIO18, 11 GPIO21, 12 GPIO33.
- No secure element on the board: the SE050 is wired to P2 (proposal: SDA 15, SCL 16, own I2C
  bus, 4.7k pull-ups to 3V3 on the SE side; GPIO17/18 for two external keys to GND; 21/33 spare).

Firmware board option `EGEKEY_BOARD_WS_TOUCH128` (2026-12-13, built, not yet run on the board):
- Build: `idf.py -B build-ws_touch128 -D SDKCONFIG=build-ws_touch128/sdkconfig
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.board.ws_touch128" build`; flash with
  `tools/egekey_dev.py flash --build firmware/build-ws_touch128`.
- SE050E2 on I2C GPIO15/16 (own bus, internal pull-ups on as well), OK/NO buttons GPIO17/18,
  no status LED, console on UART0 through the CH343P (`CONFIG_ESP_CONSOLE_UART_DEFAULT`), quad
  PSRAM.
- Display: GC9A01A driver in `components/display` (controller choice `EGEKEY_TFT_GC9A01`,
  vendor init sequence, MADCTL 0x08, INVON, 40 MHz). Text area 192x140 at offset 24/50 inside
  the circle, 6x10 font drawn at scale 2 (12x20 px cells): 16 columns x 7 rows. Unchecked on
  the panel: colour order, inversion, offsets.
- UI: `add_line` now continues long text on the next lines instead of cutting it, on every
  board. This also fixes a latent cut on the 26-column EgeKey BT display for very large
  amounts ("(18446744073709551615 ugnot)" is 29 characters). Narrow displays get shorter
  control lines ("Hold OK 2s=SIGN"). ESER regression after the change: self test PASS,
  `hdtest` PASS.
- Not yet used: CST816S touch, QMI8658A IMU, battery ADC.


Recovery phrase onboarding, dry run (`seeddemo`, development builds only, 2026-12-13):
- Real entropy (ESP32 RNG with the SAR ADC source XOR SE050 GetRandom; no SE means no phrase),
  24 words shown only on the display (12 per page on ESER), then 3 random positions checked
  with 4 choices each (USER short = move, hold 1 s = pick, BOOT = cancel, 5 min timeout); a
  wrong pick goes back to the words. Then the account-0 address is derived and shown, and the
  entropy, word indices, key and line buffers are wiped. Nothing is stored; no SE object is
  created; the words are never printed or logged. Serial: `EGEKEY_SEEDDEMO {"result",
  "stored":false,"address"}`.
- ESER hardware result: `"result":"verified"`, address shown on the device and printed
  (g1wf4lkjtxvwt5eqll4apktx3kfytpe7rn27uzrl, a discarded test phrase); SE objects still 28.
  An earlier attempt ended as `cancelled`: the owner pressed a board button by mistake (the
  log then shows a reset reported as power-on, which is how an EN/RESET press appears).

SE storage of the recovery phrase wallet (`seedcreate`, code done 2026-12-13, not yet run):
- Objects (owner approval 2026-12-13): wallet key 0x45474B03 (secp256k1 key pair imported with
  WriteECKey, origin EXTERNAL), seed 0x45474B20 (32-byte binary file, the BIP39 entropy), both
  bound to the UserID object 0x45474B10 (created if absent; value in ESP32 NVS, as for the
  transaction key).
- Policies: UserID session signs with the key, reads/deletes the seed; the default session reads
  the public key and verifies, and cannot read the seed or sign. Development builds (owner
  decision 2026-12-13) also give the default session DELETE on the UserID, key and seed objects
  they create, so a development board can always be cleaned up even if the NVS value is lost.
  Objects keep that policy under later builds. `walletdelete` (development builds, on-device
  approval) removes them; the UserID only when no transaction key exists.
- Store checks: SE public key equals the derived one, a UserID-session signature over
  SHA-256("EgeKey wallet import check") verifies, the seed reads back, the default session's seed
  read and sign are refused. A failed check removes the two objects that call created.
- Known limits on the development board: the UserID value is in plain NVS (flash encryption
  needs eFuses, not allowed), and the private key crosses I2C once in clear during the import
  (no SCP03). A wallet made on ESER is a test wallet only.
- `gnoverify -attest` accepts origin EXTERNAL for 0x45474B03 only.
- First run on ESER (2026-12-13): UserID 0x45474B10 created, seed and key written, then the
  UserID-session seed read was refused (SW 6986): on applet 3.x the middleware drops a
  common-policy READ ("can_Read is not applied"). The store removed the key and the seed itself
  (SW 9000 both); the UserID stayed (objects 28 -> 29, tx state auth_only). Fix: the seed's
  READ right for the UserID session now comes from a file policy (applied on 3.x and 7.x).
- Second store on ESER (2026-12-13), after the fix: `"result":"stored"`, all checks true
  (pubkey_match, sign_verified, seed_match, default seed read refused SW 6986, default sign
  refused SW 6986), objects 29 -> 31, wallet address g1c0gwgdcttwqd6dlslskqmnxwjzs46k5wx7ysxc
  (test wallet). After a reset the wallet is `ready` with the same key. `attest wallet`
  verified by `gnoverify -attest` against the NXP root: origin EXTERNAL, policies
  0x45474B10 SIGN|VERIFY|READ|DELETE and default VERIFY|READ|DELETE, chain
  Attest <- Intermediate-AttestationCAvE206 <- RootCAvE506 PASS. Logs:
  `logs/attest/20261213-eser2-seedcreate.log`, `logs/attest/20261213-eser2-wallet.log`.
  Applet 3.x notes from the middleware: asym-key READ and forbid_Derived_Output are "not
  applied" on 3.x (reading a key pair's public part is allowed anyway).
- Not yet done: signing transactions with the wallet key (signing still uses 0x45474B02), showing
  the words again from the stored seed, further accounts, a gnokey cross-check of this wallet's
  address with its words (only the owner has them).
- Signing with the wallet key (2026-12-13): the signer address in the payload selects the key
  (wallet 0x45474B03 or device key 0x45474B02; different addresses, never ambiguous); the
  approval screen says "From: wallet (24 words)" or "From: device key"; EGEKEY_SIGNED has
  "key". `egekeytx -key auto|wallet|tx` (auto: wallet if ready); `-offline-account/-sequence`
  sign without the chain (no broadcast). ESER result: offline MsgSend (1ugnot to itself,
  account 0 / sequence 0, never valid on chain) approved on the device, signed by the wallet key
  in 169 ms, `std.VerifySignaturePayload` OK, pubkey 02c2cfef...47a9f3
  (`host/egekeytx/logs/20261213-wallet-offline-send.json`). Not broadcast: the wallet address
  has no account on onyx yet.
- First on-chain tx with the wallet key (2026-12-13, owner approved): MsgSend 1 GNOT from
  g1c0gwgdcttwqd6dlslskqmnxwjzs46k5wx7ysxc (account 9188, sequence 0) to the faucet
  g1jf3xq3yur9tp9ts0h9qkl9t96kptvzq8cwshyw, memo "EgeKey wallet key first tx", approved on
  ESER, signed in the SE in 165 ms, `std.VerifySignaturePayload` OK, broadcast through Onbloc's
  RPC (https://onyx.rpc.onbloc.xyz, the endpoint in Adena's chain config; the official
  rpc.onyx.testnets.gno.land gave 502/timeouts at the time). Tx
  6AF040F2D8FDCC0935308A68CD96E95D9043E7EE97073F9F719E9752A0388951, block 1828367
  (2026-12-13T10:25:54Z), gas 934205/1223634, Error null. Cross-checked on a second node
  (Cumulo, https://gno.rpc.testnet.cumulo.me): same height, no error; account sequence 1,
  balance 98997552ugnot (100 GNOT - 1 GNOT - 2448ugnot fee). Funding tx from the faucet:
  E5B4470F284D126B9A5997C958805DCBA504CEF96A03EDB6F1263EE7D6C9E4F7 (block 1828047).
  Signed tx: `host/egekeytx/logs/tx/20261213T102555Z-send.json`.
- `egekeytx -remote` takes a comma-separated list; the default is the official onyx RPC, Onbloc
  (https://onyx.rpc.onbloc.xyz) and Cumulo (https://gno.rpc.testnet.cumulo.me). The tool asks
  all of them for their status in parallel (10 s) and uses the one serving -chainid, not catching
  up, last block under 5 minutes old, with the highest height; skipped endpoints are listed.
  A node is only a relay: the device shows and signs the exact payload.

### 16.x Device PIN (2026-12-13)

Owner decisions: the PIN is checked on the ESP32 for now; the product (SE050E2) gets a PIN-bound SE
authentication object with the SE's own retry counter, after separate owner approval. Ten wrong
PINs in a row make the wallet unusable on the device (restore from the 24 words).

- `firmware/main/pin.c`: 6 digits; NVS namespace `egekey_pin` holds a 16-byte random salt,
  PBKDF2-HMAC-SHA256 (20000 rounds) of the digits and the fail counter. The counter is raised
  and committed before the comparison (a power cut cannot give a free try); a counter already at
  10 wipes on the next unlock attempt. The PIN is never stored, printed or logged.
- Locked at boot and after `CONFIG_EGEKEY_AUTOLOCK_S` (300 s) without a button press (serial
  traffic does not keep it unlocked). `lock` locks at once; `pin` prints `EGEKEY_PIN`;
  `pinset` sets or changes it (the old PIN first).
- Signing (after the parse and policy checks, so a request the device would refuse anyway never
  asks for the PIN), `seedcreate`, `txprovision` and `walletdelete` call `require_unlock`; with no
  PIN set they ask to set one first.
- Entry with two buttons: each digit starts at a random value, USER = +1, USER hold 1 s = take,
  REJECT = back (cancel on the first digit); entered digits show as `*`.
- Owner decision (2026-12-13): no on-device recovery check and no showing of the words again;
  ten wrong PINs block the device.
- Block (10th wrong PIN): writes `blocked`=1 in `egekey_pin` (never cleared by the firmware),
  then erases the UserID value (`userid` in the tx NVS namespace); the erase is repeated at every
  boot while blocked. Neither the wallet key nor the tx key can sign again and the seed cannot be
  read; every key operation and `pinset` is refused and the screen shows BLOCKED. No SE object,
  credential or policy is changed. The 24 words still open the wallet in another wallet app.
  Consequence on a production build: the SE objects can then only be deleted from a UserID
  session, which no longer exists, so the device cannot hold a wallet again under these object
  IDs. Dev builds can still delete them from the default session.
- Not tested on hardware: blocking the ESER would end its test wallet.
- Limit: an attacker who can read the ESP32 flash (no flash encryption on the dev boards) gets
  the salt and hash and can brute-force 10^6 PINs offline, then the UserID value. This is why the
  product moves the check into the SE.
- Fix found while testing: screens ignored USER presses that began before they were drawn but not
  REJECT presses, so a stale BOOT press cancelled `pinset` at once (likely also the earlier
  "cancelled" seed runs). `seed_wait` now ignores earlier presses of both buttons.
- ESER test: `pinset` ok; `lock`; offline MsgSend (account 9188, sequence 1, 1ugnot, memo "PIN
  test, not broadcast"): the device asked for the PIN, a wrong PIN was refused, the right one
  accepted, owner approved, signed in 164 ms, `std.VerifySignaturePayload` OK, fail counter back
  to 0. Not broadcast. `host/egekeytx/logs/tx/20261213T105140Z-send.json`.
- Lock checks on ESER: 330 s without a button press gave `"locked":true`; after a reset the
  device also boots locked (`"set":true,"locked":true,"fails":0`).
- Owner check (2026-12-13): the owner entered the 24 words into gnokey and got the device's
  wallet address g1c0gwgdcttwqd6dlslskqmnxwjzs46k5wx7ysxc (backup confirmed).

### 16.y MsgRun and MsgAddPackage on the device (2026-12-13)

Owner decisions: both are signed with a summary instead of the code: file names, sizes and the
package hash (MsgRun "summary only", MsgAddPackage "file list + hash"). The package hash is
SHA-256 of the `sha256sum` lines of the files sorted by name, so on any computer
`LC_ALL=C sha256sum <files sorted by name> | sha256sum` gives the value the device shows.

- `gno_tx`: `/vm.m_run` and `/vm.m_addpkg` in one canonical form (see gno_tx.h). File bodies
  are decoded on the device with exactly Go encoding/json's escapes; `�` (invalid UTF-8 at
  the sender), other `\u` forms, raw invalid UTF-8 and raw U+2028/2029 are refused, so the hash
  is over the files that were sent. Limits: 96 KB payload, 64 KB of files, 32 files, 64-char file
  names. MsgRun: package name `main`, empty path; `max_send` shown ("It may send out: nothing"
  when empty). MsgAddPackage: `gno.land/r/` or `gno.land/p/`; "Realm init() runs as you" and
  "Max deposit: no limit" shown in amber. Package type: absent or MPUserAll / MPUserProd /
  MPUserTest (gnokey's reader sets it; stdlib types refused). The canonical re-serialisation
  check now compares in place (no second buffer).
- Firmware: the request buffer (96 KB) is allocated at boot (PSRAM when present). Payloads above
  512 bytes go as `signbegin <len>`, `signdata <hex>` (acknowledged with `EGEKEY_CHUNK`) and
  `signend`. The serial reader now joins lines the console hands over in pieces, and the receive
  buffers are 8 KB: with 2 KB buffers a 4 KB line lost bytes (found in the first hardware test).
  Screen list limit 96 -> 160 lines (an overflowing list is still never signed).
- `egekeytx addpkg -dir DIR -pkgpath P` / `egekeytx run -dir FILE_OR_DIR [-max-send C]`: packages
  are read with gnokey's `gno.MustReadMemPackage`; the tool prints the file list, the package
  hash and the shell command to check it.
- Host tests: random MsgRun / MsgAddPackage payloads from the official gno code (bodies with every
  escape case, multi-byte UTF-8, U+2028/2029, U+FFFD), the largest accepted package (64 KB, 96 KB
  payload), the real egekey realm read like gnokey, and must-reject cases; the C parser's sizes,
  per-file hashes and package hash must equal Go's, and the shown fields plus the decoded bodies
  must rebuild the exact payload. 10555 vectors, PASS.
- ESER, offline, not broadcast, owner checked every shown field:
  - MsgAddPackage of the egekey realm (8 files, 25933 bytes, type MPUserAll, 28671-byte payload
    in chunks), package hash e31cdb30a8bd5f6993742bf45761ed9928f7965df03d5c6919967830e1ecfa81
    (equal to `sha256sum` on the source), signed in 170 ms, `std.VerifySignaturePayload` OK.
    `host/egekeytx/logs/tx/20261213T123902Z-addpkg.json`.
  - MsgRun of a 65-byte main.gno, hash d64feb9d...3ad49eae, signed in 169 ms, verify OK.
    `host/egekeytx/logs/tx/20261213T123952Z-run.json`.

### 16.z Fuzzing and independent security review (2026-12-13)

Fuzzing of the sign-doc parser (`firmware/test/fuzz_tx.c`, dictionary `fuzz_tx.dict`). Each
accepted input must:
- re-serialise to exactly the input;
- keep every field span inside the payload and within its limit;
- decode each package body, with an independent decoder, to the same size and SHA-256;
- give the same package hash, and have no duplicate file names;
- parse the same way a second time.
Each refused input must report an error offset inside the input.
- `tools/test_host.sh` runs `tx_test` over all vectors under ASan/UBSan (0 failures) and a 20 s
  structure-aware mutation run (no failures).
- A structure-aware run (gcc, about 3.2 M executions) had no failures.
- A coverage-guided libFuzzer run (clang 18, ASan/UBSan, 6 workers, 2 h, 2026-12-13) finished: 1.62 billion executions, coverage 1819 edges, corpus 482, 0 crashes, 0 timeouts, 0 OOMs.

An independent review of the PIN, the serial protocol, the request buffer and the parser
found no critical or high issues. Its findings and their fixes:
- M1, fixed: a host that kept the serial event queue busy could stop the auto-lock, because
  the lock was only applied when the queue was idle. It is now checked on every loop pass and
  in `require_unlock` before any key operation.
- L1, fixed: `txprovision` and `walletdelete` built their confirm screen before the PIN
  screens, which reuse the same lines, so the confirm screen was blank. The PIN is now asked
  first.
- L2, fixed: a sign, attest or lock request that arrived while another screen was open was
  dropped. Its pending flag stayed set, so every later request got BUSY until reboot. Such
  requests are now answered, with the flag cleared, and a lock request is applied at once.
- L3, partly fixed: the memo line shows its length ("Memo (N chars):"), so a memo that imitates
  further fields stands out.
- L4, fixed: the PIN salt and hash were two NVS writes; a power cut in between could lock the
  owner out. They are now one blob (`rec`); the old two-blob record is still read, and is
  replaced at the next PIN change.
- L5, documented: a device with keys but no PIN can be claimed by whoever sets the PIN first.
  The PIN is set when the wallet is created.

Hardware: the fixed firmware boots on ESER, still reads the PIN record in the old format
(`set:true, locked:true, fails:0`), and the wallet is ready.

### 16.w Demo video recording (2026-12-13)

Filmed on ESER with the owner pressing the buttons; terminal sessions recorded by `media/rec.py`,
video built by `media/render.py` (media/ is not versioned).
- Owner-approved MsgSend, wallet key, 1 GNOT to g1xhu76...km5w: tx
  `6B5058533E73604EF9892731247FB48E74CCF10489C1666717E433864AC6286D`, block 1831556, gas 934590
  of 1224135. Signed in 164 ms, `std.VerifySignaturePayload` OK, and the block holds the signed bytes.
- A reject of the same transfer, unbroadcast, gave `EGEKEY_REJECTED {"reason":"rejected by user"}`.
- An offline MsgAddPackage of `realms/egekey` (8 files, 25877 bytes) showed package hash
  b40984bfa1896cd659c852b99eb9a0541c02dda05e5d8c202a99a0b453f88251. `sha256sum` gives the same
  hash. The owner rejected it on the device.
- SE050 attestation of the wallet key: `gnoverify -attest` RESULT PASS, with a new nonce.
- The PIN entry is cut out of the video.
- After the video (2026-12-14) the realm's Render text was corrected before the mainnet
  deployment: "Secure element attestation is not implemented." became "Secure element
  attestation is verified off chain with gnoverify, not by this realm." The package hash in the
  video (b40984bf...) belongs to the 2026-12-13 files and to the live onyx-1 package; the
  mainnet package hash is 6258a4ed5273911bc51832f0b2858655a8da6e7668fa496ae61bc3825aa5a232
  (8 files, 25914 bytes). `gno test` 6/6 PASS and `gno lint` clean after the change.

## 17. Second ESER after the NVS loss (2026-12-16): NEW OBJECT IDS, NOTHING DELETED

- On 2026-12-15 another project's merged-bin flash erased the NVS of the second ESER
  (MAC b8:1f:3f:a4:56:1c). The UserID value lived only there, so 0x45474B03 (wallet), 0x45474B20
  (seed) and the other key bound to that UserID cannot be used. By then the board also held other projects'
  objects (0x53544C01, 0x53544C02, 0x45475051).
- Owner decision: delete nothing, no factory reset. The four EgeKey object IDs are Kconfig
  options (`EGEKEY_SE_TX_KEY_ID`, `EGEKEY_SE_TX_AUTH_ID`, `EGEKEY_SE_WALLET_KEY_ID`,
  `EGEKEY_SE_SEED_ID`; defaults unchanged). This board's build sets:

```
CONFIG_EGEKEY_SE_TX_KEY_ID=0x45474B12
CONFIG_EGEKEY_SE_TX_AUTH_ID=0x45474B11
CONFIG_EGEKEY_SE_WALLET_KEY_ID=0x45474B13
CONFIG_EGEKEY_SE_SEED_ID=0x45474B21
```

- Flashed from the committed code (0x0, 0x8000, 0x10000 only). The owner set a new PIN
  and approved `txprovision`: tx address g1syqg4vz2tp4kt955eyydecmqans4p79047hazs; `attest tx`
  RESULT PASS, origin INTERNAL.
- The owner chose to put the deployer account g1xhu76lewupu25yh2yqgfst5pdfjs6lvhngkm5w (a
  phrase that already lived in gnokey) on the board for the demo video. New development-only path: `egekeytx seedimport -expect g1...` reads the words with echo off,
  checks them and sends only the 32-byte entropy; the firmware's `seedimport` runs the
  seedcreate store path (address and new objects on screen, button hold, store, checks). The
  owner typed the words. Wallet ready at g1xhu76...; `attest wallet` RESULT PASS, origin
  EXTERNAL. SE objects: 39.
- Note: recreating 0x45474B10 with a new value would revive the old objects, because their
  policies name the auth object ID. Development builds allow that (default-session delete on
  the UserID); production builds do not.
