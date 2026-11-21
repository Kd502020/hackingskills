# Deserialization — wire-signature fingerprinting, gadget chains, padding oracle/ViewState

Insecure deserialization is one of the highest-signal-to-noise categories available once you know what to look for in the raw bytes — the wire format itself usually announces the language before you've even found a gadget chain.

## Wire-signature fingerprinting

Check any opaque-looking token, cookie, or parameter value (especially base64-looking blobs) against these signatures before assuming it's just an encoded session ID:

| Signature (decoded bytes / base64 prefix) | Format |
|---|---|
| `rO0AB` (base64) / `ac ed 00 05` (hex) | Java serialized object stream |
| `gASV` (base64) / `\x80\x04` (hex, pickle protocol 4) | Python pickle |
| `O:`, `a:`, `s:` (as plain text prefixes, e.g. `O:8:"ClassName"`) | PHP serialized object/array/string |
| `_$$ND_FUNC$$_` (plain text substring) | node-serialize (Node.js) |
| PHAR magic bytes (`__HALT_COMPILER();`) near end of file, `GBMB` footer | PHP phar archive (phar deserialization trigger via a file-operation function) |

Finding any of these in a parameter you control — not just a cookie — is a strong signal the app deserializes untrusted input, which is the precondition for the whole class.

## Per-language gadget chains

- **Java**: requires a gadget chain from a library already on the classpath (`CommonsCollections`, `Spring`, etc.) — `ysoserial` generates ready-made payloads per known gadget chain. Fingerprint the app's dependencies (`bbhunt js`'s dependency manifests, or error-message stack traces) before guessing which chain applies; firing chains blind wastes requests and can trip alerting without result.
- **Python pickle**: a crafted `__reduce__` method in a pickled object can execute arbitrary code on unpickling — proof should be a single bounded command (`id`, `whoami`, OOB callback), never a reverse shell.
- **PHP**: requires a "POP chain" (property-oriented programming) through a magic method (`__wakeup`, `__destruct`, `__toString`) defined somewhere in the app's own classes or a loaded library — PHPGGC is the equivalent of `ysoserial` for PHP gadget chains.
- **node-serialize**: the classic payload embeds an immediately-invoked function expression inside the serialized structure's function placeholder — executes on deserialization without needing a separate gadget chain, which is why `_$$ND_FUNC$$_` alone is close to sufficient signal.

## Padding oracle and ASP.NET ViewState

- A **padding oracle** exists when a server's error response (or timing) differs depending on whether decrypted CBC-mode ciphertext has valid PKCS#7 padding versus invalid padding — this difference lets an attacker decrypt (and, with a way to re-encrypt, forge) ciphertext without ever knowing the key, purely through oracle queries.
- **ASP.NET ViewState** is the classic real-world instance: `__VIEWSTATE` is a serialized, often-encrypted-and-MAC'd blob. If the app's `machineKey` is default/known/leaked (check for a `web.config` or `appsettings.json` leak via `bb-operate`'s content-discovery command), or if a padding-oracle exists against the ViewState decryption, the chain runs: recover/derive the key → craft a malicious serialized ViewState payload → `ysoserial.net` generates the payload for a known .NET gadget chain → submit it as `__VIEWSTATE` → deserialization RCE on a stock ASP.NET WebForms app.
- Minimum proof per `proof-standards.md`: one bounded command execution, confirmed via output or OOB callback — not a persistent shell.
