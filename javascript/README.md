# funsigner.js

Single-file, zero-dependency JavaScript library for embedding and extracting hidden text in JSON funscript data via LSB parity steganography. Works in browsers and Node.js.

## API

```js
var signed = funsigner.sign(jsonText, "my signature");
var extracted = funsigner.decrypt(signed);
// => "my signature"
```

### `funsigner.sign(jsonText, text)`

Embed signature text into a JSON string by adjusting LSBs of `actions[].at` and `actions[].pos`.

- **jsonText** *(string)* — JSON string with an `actions` array containing `at`/`pos` numeric fields.
- **text** *(string)* — Signature text to embed (ASCII, non-ASCII chars replaced with `?`).
- **Returns** *(string)* — New JSON string with signed actions.
- **Throws** if JSON is invalid, missing `actions`, or arrays are too short.

### `funsigner.decrypt(jsonText)`

Extract hidden signature text from a JSON string.

- **jsonText** *(string)* — JSON string with signed `actions`.
- **Returns** *(string|null)* — Extracted text, or `null` if no signature found.

## Usage

**Browser (script tag):**
```html
<script src="funsigner.js"></script>
<script>
  var signed = funsigner.sign(jsonStr, "hello");
  console.log(funsigner.decrypt(signed));
</script>
```

**Node.js / CommonJS:**
```js
var funsigner = require('./funsigner.js');
var signed = funsigner.sign(jsonStr, "hello");
console.log(funsigner.decrypt(signed));
```
