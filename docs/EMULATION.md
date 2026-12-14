# Emulation

Open **Files → (card) → Emulate**.

## 125 kHz RFID — RAM only
The `.rfid` text is decrypted into memory, parsed from an in-memory `FlipperFormat` (`Key type`, `Data`), and given to the
LF-RFID worker. Nothing is written to the SD card. Press **Back** to stop; the plaintext buffer is wiped. Auto-lock is
paused while emulating.

## NFC / Infrared / Picopass — temp file + stock app
Firmware loaders for these take a **file path**, not a RAM buffer. So AES asks first, decrypts the entry to
`/ext/apps_data/sov/tmp/<name><ext>`, asks the stock app to open it, and exits. The temp file is **overwritten and deleted
next time AES starts** (every start). Until then it is plaintext on the SD card; do not hand over the card in between.

## Making NFC RAM-only (optional)
The NFC app uses `NfcDevice` + `nfc_listener_alloc(nfc, protocol, nfc_device_get_data(dev, protocol))`, then
`nfc_listener_start/stop`. If your firmware's `lib/nfc/nfc_device.h` has a loader that takes a `FlipperFormat*` (or you
vendor that function), build a RAM `FlipperFormat` exactly as `rfid_start()` does in `scenes/aes_scene_emulate.c`, load it,
start the listener, and stop/free everything in `aes_scene_emulate_on_exit`. Then route `SovKindNfc` to the Emulate scene
instead of the temp-file path in `scenes/aes_scene_item.c`.

## Things to verify per firmware
`lfrfid_worker_*`, `protocol_dict_*` and `lfrfid_protocols` (RFID), and `loader_start_detached_with_gui_error` plus the
stock app names `"NFC"`, `"Infrared"`, `"Picopass"` (temp-file path). A compile or launch error points at exactly these.
