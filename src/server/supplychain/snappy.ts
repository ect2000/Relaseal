// Raw Snappy block decompression (format description: google/snappy format_description.txt).
// GitHub serves attestation bundles Snappy-compressed (".json.sn").

export class SnappyError extends Error {}

export function snappyDecompress(input: Uint8Array, maxOutput = 8 * 1024 * 1024): Uint8Array {
  let pos = 0;
  let length = 0;
  for (let shift = 0; ; shift += 7) {
    if (pos >= input.length || shift > 28) throw new SnappyError("Bad length header");
    const b = input[pos++];
    length |= (b & 0x7f) << shift;
    if (!(b & 0x80)) break;
  }
  if (length > maxOutput) throw new SnappyError("Output too large");
  const out = new Uint8Array(length);
  let op = 0;
  const need = (n: number) => {
    if (pos + n > input.length) throw new SnappyError("Truncated input");
  };
  while (pos < input.length) {
    const tag = input[pos++];
    const type = tag & 3;
    if (type === 0) {
      let len = tag >> 2;
      if (len >= 60) {
        const bytes = len - 59;
        need(bytes);
        len = 0;
        for (let i = 0; i < bytes; i++) len |= input[pos++] << (8 * i);
      }
      len += 1;
      need(len);
      if (op + len > length) throw new SnappyError("Literal overflows output");
      out.set(input.subarray(pos, pos + len), op);
      pos += len;
      op += len;
      continue;
    }
    let len: number;
    let offset: number;
    if (type === 1) {
      need(1);
      len = ((tag >> 2) & 7) + 4;
      offset = ((tag >> 5) << 8) | input[pos++];
    } else if (type === 2) {
      need(2);
      len = (tag >> 2) + 1;
      offset = input[pos] | (input[pos + 1] << 8);
      pos += 2;
    } else {
      need(4);
      len = (tag >> 2) + 1;
      offset = (input[pos] | (input[pos + 1] << 8) | (input[pos + 2] << 16) | (input[pos + 3] << 24)) >>> 0;
      pos += 4;
    }
    if (offset === 0 || offset > op || op + len > length) throw new SnappyError("Bad copy");
    for (let i = 0; i < len; i++, op++) out[op] = out[op - offset];
  }
  if (op !== length) throw new SnappyError("Length mismatch");
  return out;
}
