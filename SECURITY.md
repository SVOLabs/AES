# Sercurity Policy 

SOV (Sercure Object Variable) Is an **Flipper Zero ©** App designed to encrypt `.nfc | .rfid | .ir | .picopass` files into a formart called `.sov (Sercure Object Variable)`

### .sov Format

Each file is encrypted With AES-256-GCM which is one of the best encryption methods for these types of files. The file is encrypted like this: `<random>.sov` and only the **Flipper Zero ©** can decode it with the keys in RAM.

### What does this protect me from?

It protects users from having their `.nfc | .rfid | .ir | .picopass` files stolen and read. Since those files can hold sensitive information **(e.g. Office Keys, Keypad Keys, Hotel Keys)**

Someone on a PC (Personal Computer) can read those files bytes and memory with tools made from those said files.

## Reporting bugs / vulnerabilities within SOV

Create an private repo (repository) and change the code to whatever needs to be fixed. Then make a pull request or an issue on Github © about the issue, what file, and the code that needs to be fixed. Provide the fixed code also with the issue / pull request.


