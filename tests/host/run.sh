#!/bin/sh
# Host-side tests for lib/sov_crypto.c + lib/sov_kdf.c using a mock HAL (needs OpenSSL dev headers).
set -e
cd "$(dirname "$0")"
OSSL_INC="${OSSL_INC:-}"      # e.g. -I/usr/include/node if openssl headers live elsewhere
OSSL_LIB="${OSSL_LIB:--lcrypto}"  # e.g. /usr/lib/x86_64-linux-gnu/libcrypto.so.3
gcc -O1 -g -Wall -Wextra -D_GNU_SOURCE $OSSL_INC -Istubs -include stubs/furi.h \
    -o /tmp/sov_test test_sov.c mock_hal.c ../../core/sov_crypto.c ../../core/sov_kdf.c ${OSSL_LIB:--lcrypto}
/tmp/sov_test /tmp/sample.sov
python3 verify_container.py /tmp/sample.sov
