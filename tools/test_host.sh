#!/bin/sh
# Host-side tests: Go verifier self-test + firmware C helpers against official gno vectors.
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
export PATH=/opt/go/bin:$PATH
OUT=${TMPDIR:-/tmp}/egekey-test
mkdir -p "$OUT"
cd "$ROOT/host/gnoverify"
go build -o gnoverify .
./gnoverify -selftest | tail -1
./gnoverify -vectors "$OUT/vectors.txt"
cc -std=c11 -Wall -Wextra -Werror -I"$ROOT/firmware/components/gno_crypto/include" \
   "$ROOT/firmware/test/host_test.c" "$ROOT/firmware/components/gno_crypto/gno_crypto.c" -o "$OUT/host_test"
"$OUT/host_test" "$OUT/vectors.txt"
# mbedTLS from ESP-IDF, built for the host with its default configuration (SHA-256 for the
# tx parser, PBKDF2 / HMAC / secp256k1 for the BIP39 / BIP32 test).
MBED=/opt/esp/esp-idf-v5.3.1/components/mbedtls/mbedtls
mkdir -p "$OUT/mbedtls"
if [ ! -f "$OUT/mbedtls/libmbedcrypto.a" ]; then
  for c in "$MBED"/library/*.c; do
    cc -std=c11 -O1 -c -I"$MBED/include" -I"$MBED/library" "$c" -o "$OUT/mbedtls/$(basename "$c" .c).o"
  done
  ar rcs "$OUT/mbedtls/libmbedcrypto.a" "$OUT"/mbedtls/*.o
fi
# Sign payload parser (firmware/components/gno_tx) against official gno payloads.
cd "$ROOT/host/egekeytx"
go build -o egekeytx .
./egekeytx vectors -gen "$OUT/tx_vectors.txt"
cc -std=c11 -Wall -Wextra -Werror -I"$MBED/include" -I"$ROOT/firmware/components/gno_crypto/include" \
   -I"$ROOT/firmware/components/gno_tx/include" "$ROOT/firmware/test/tx_test.c" \
   "$ROOT/firmware/components/gno_tx/gno_tx.c" "$ROOT/firmware/components/gno_crypto/gno_crypto.c" \
   "$OUT/mbedtls/libmbedcrypto.a" -o "$OUT/tx_test"
"$OUT/tx_test" "$OUT/tx_vectors.txt" "$OUT/tx_results.txt"
./egekeytx vectors -check "$OUT/tx_vectors.txt" -results "$OUT/tx_results.txt"
# The same parser under AddressSanitizer / UndefinedBehaviorSanitizer: all vectors, then a short
# mutation-fuzz run (firmware/test/fuzz_tx.c; run it longer by hand: fuzz_tx vectors seed seconds).
SAN="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
TXSRC="$ROOT/firmware/components/gno_tx/gno_tx.c $ROOT/firmware/components/gno_crypto/gno_crypto.c"
TXINC="-I$MBED/include -I$ROOT/firmware/components/gno_crypto/include -I$ROOT/firmware/components/gno_tx/include"
cc -std=c11 -Wall -Wextra -Werror $SAN $TXINC "$ROOT/firmware/test/tx_test.c" $TXSRC "$OUT/mbedtls/libmbedcrypto.a" -o "$OUT/tx_test_asan"
"$OUT/tx_test_asan" "$OUT/tx_vectors.txt" "$OUT/tx_results_asan.txt"
cc -std=c11 -Wall -Wextra -Werror $SAN $TXINC "$ROOT/firmware/test/fuzz_tx.c" $TXSRC "$OUT/mbedtls/libmbedcrypto.a" -o "$OUT/fuzz_tx"
(cd "$OUT" && ./fuzz_tx tx_vectors.txt 1 20 | tail -1)
# BIP39 / BIP32 (firmware/components/gno_hd) against gnokey's own derivation.
cd "$ROOT/host/gnoverify"
./gnoverify -hdvectors "$OUT/hd_vectors.txt"
cc -std=c11 -Wall -Wextra -Werror -I"$MBED/include" -I"$ROOT/firmware/components/gno_crypto/include" \
   -I"$ROOT/firmware/components/gno_hd/include" -I"$ROOT/firmware/components/gno_hd" \
   "$ROOT/firmware/test/hd_test.c" "$ROOT/firmware/components/gno_hd/gno_hd.c" \
   "$ROOT/firmware/components/gno_crypto/gno_crypto.c" "$ROOT/firmware/components/gno_crypto/gno_hash.c" \
   "$OUT/mbedtls/libmbedcrypto.a" -o "$OUT/hd_test"
"$OUT/hd_test" "$OUT/hd_vectors.txt"
