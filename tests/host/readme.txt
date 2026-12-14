Host tests for `core/sov_crypto.c` and `core/sov_kdf.c` using a mock Flipper HAL backed by OpenSSL.

Run `./run.sh` (set `OSSL_INC` / `OSSL_LIB` if OpenSSL headers/libs are not in the default paths).
                
The mock is NOT the real hardware: it checks the logic, format and tamper handling, not Flipper API availability.
