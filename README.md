# FunSigner

<img src="./resources/logo.png" alt="logo" width="100">

A tool for signing and copyright declaration of Funscript files — embed hidden signatures into Funscript JSON via LSB parity steganography with forward error correction and block interleaving.

## How It Works

FunSigner hides a text signature inside a Funscript JSON file by modifying the least significant bit (parity) of each `at` and `pos` value.

The encoding pipeline:
1. The text is formatted into a payload packet (MAGIC marker + length + data + checksum), padded and error-correction encoded
2. The encoded codewords are block-interleaved to spread burst errors
3. The interleaved bits are written redundantly into both the `at` and `pos` arrays (RAID-1 mirroring) by adjusting each value's parity

The decoding pipeline:
1. Parse the JSON and extract the LSB of every `at` and `pos` value
2. Deinterleave the bitstream and split into codewords
3. Decode each codeword (correcting errors within each codeword)
4. Scan the recovered data for the MAGIC marker, validate length and checksum, and extract the original text

## Before and After Signing

<img src="./resources/s_5.webp" alt="" width="600">

## Robustness and Limitations

FunSigner is a **signature and copyright declaration tool**, not a cryptographic security mechanism. It provides reasonable robustness for asserting authorship but **cannot prevent** malicious tampering by a determined attacker.

**Robust in practice:**
- Withstands random position jitter
- Tolerates overall timestamp shifts and moderate stretching/compression
- Survives element appending and tail deletion

**Known limitations:**
- Not suitable for very short scripts.
- The signature can be overwritten.

## Open Source Components

The following parts of FunSigner are **open source** (MIT License):

| Component | Path | Description |
|-----------|------|-------------|
| CLI Source | `cli.py` | Command-line interface (argparse) |
| Core Library | `src/` | BCH encoder/decoder, interleaver, JSON I/O |
| Python Module | `python/funsigner.py` | Single-file, zero-dependency reusable module |
| JavaScript Library | `javascript/funsigner.js` | UMD library for browser and Node.js |

## Quick Start

### CLI (from source)

```bash
python cli.py -t "my signature" input.funscript
python cli.py -m d input_signed.funscript
```

<img src="./resources/s_1.webp" alt="" width="800">

<img src="./resources/s_2.webp" alt="" width="400">

### Python Module

The reusable module lives at `python/funsigner.py` — a single file with zero external dependencies. Copy it into any project and import directly:

```python
import funsigner

signed = funsigner.sign(json_text, "my signature")
extracted = funsigner.decrypt(signed)
```

| API | Description |
|-----|-------------|
| `sign(json_text: str, text: str) -> str` | Embed `text` into the JSON string, return a new signed JSON string |
| `decrypt(json_text: str) -> str \| None` | Extract hidden text from a signed JSON string, or `None` if not found |

- Only requires Python's standard `json` module
- Input must be valid JSON with an `actions` array containing `at`/`pos` numeric fields
- Non-ASCII characters in the signature text are automatically replaced with `?`

### JavaScript

The library `javascript/funsigner.js` is a UMD (Universal Module Definition) module — works in browsers, Node.js, and AMD loaders without any dependencies.

**Browser (script tag):**
```html
<script src="funsigner.js"></script>
<script>
  var signed = funsigner.sign(jsonText, "my signature");
  var extracted = funsigner.decrypt(signed);
</script>
```

**Node.js / CommonJS:**
```js
var funsigner = require('./funsigner.js');
var signed = funsigner.sign(jsonText, "my signature");
var extracted = funsigner.decrypt(signed);
```

**AMD (RequireJS):**
```js
require(['funsigner'], function(funsigner) {
  var signed = funsigner.sign(jsonText, "hello");
});
```

| API | Description |
|-----|-------------|
| `funsigner.sign(jsonText, text)` | Embed `text` into the JSON string, return a new signed JSON string |
| `funsigner.decrypt(jsonText)` | Extract hidden text from a signed JSON string, or `null` if not found |

## Support Development

FunSigner is open source and free to use. If you find it useful, consider purchasing the [pre-built executables](https://beyondblackwall.com/funsigner) to support ongoing development.

`funsigner.exe` (CLI) and `funsigner_gui_v1.0.0.exe` (GUI) are ready-to-run Windows tools — no Python environment required. Just download, unzip, and use them directly from any command prompt or integrate them into your workflow.

## License

This project is licensed under the [MIT License](./LICENSE.txt).
