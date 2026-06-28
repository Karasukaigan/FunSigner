# funsigner.py

Single-file, zero-dependency Python module for embedding and extracting hidden text in JSON funscript data via LSB parity steganography.

## API

```python
import funsigner

signed = funsigner.sign(json_text, "my signature")
extracted = funsigner.decrypt(signed)
# => "my signature"
```

### `sign(json_text, text)`

Embed signature text into a JSON string by adjusting LSBs of `actions[].at` and `actions[].pos`.

- **json_text** *(str)* — JSON string with an `actions` array containing `at`/`pos` numeric fields.
- **text** *(str)* — Signature text to embed (ASCII, non-ASCII chars replaced with `?`).
- **Returns** *(str)* — New JSON string with signed actions.
- **Raises** `ValueError` if JSON is invalid, missing `actions`, or arrays are too short.

### `decrypt(json_text)`

Extract hidden signature text from a JSON string.

- **json_text** *(str)* — JSON string with signed `actions`.
- **Returns** *(str|None)* — Extracted text, or `None` if no signature found.

## Notes

- No external dependencies (stdlib only).
- Supports both `.json` and `.funscript` content (any JSON with `actions[].at` / `actions[].pos`).
- Robust against element deletion, append, and moderate bit-level corruption via BCH(127,106,3) + block interleaving.
