// A transport-independent browser/Node host adapter for the compiled WASM
// verifier. Host owns authentication, cancellation, timeout and channel.
const MAX_HEADER = 4096;
const MAX_DATA = 65536;

/** Parse arbitrary transport chunk boundaries into bounded protocol frames.
 * A clean stream end is mandatory; a trailing partial header is an error.
 * The verifier returns bytes only after final digest and EOF validation.
 */
export async function receiveRange(readable, wasm, request, expectedSha256) {
  const verifier = new wasm.WasmRangeVerifier(JSON.stringify(request), expectedSha256);
  const reader = readable.getReader();
  const header = new Uint8Array(5);
  let headerUsed = 0, payload = null, payloadUsed = 0, kind = 0;
  let completed = false;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array)) throw new Error("expected byte stream");
      let offset = 0;
      while (offset < value.length) {
        if (payload === null) {
          const n = Math.min(5 - headerUsed, value.length - offset);
          header.set(value.subarray(offset, offset+n), headerUsed);
          headerUsed += n;
          offset += n;
          if (headerUsed !== 5) continue;
          kind = header[0];
          const length = new DataView(header.buffer).getUint32(1);
          if (![2,3,4,5].includes(kind) || length > (kind === 3 ? MAX_DATA : MAX_HEADER))
            throw new Error("invalid frame header");
          if (length === 0) {
            verifier.accept_frame(kind, new Uint8Array());
            headerUsed = 0;
            continue;
          }
          payload = new Uint8Array(length);
          payloadUsed = 0;
        }
        const n = Math.min(payload.length - payloadUsed, value.length - offset);
        payload.set(value.subarray(offset, offset+n), payloadUsed);
        payloadUsed += n;
        offset += n;
        if (payloadUsed === payload.length) {
          verifier.accept_frame(kind, payload);
          payload = null;
          headerUsed = 0;
        }
      }
    }
    if (headerUsed !== 0 || payload !== null) throw new Error("truncated frame");
    const result = verifier.finish();
    completed = true;
    return result;
  } finally {
    if (!completed) await reader.cancel().catch(() => {});
    reader.releaseLock();
    verifier.free();
  }
}

/** Produce the bounded request bytes for a trusted host-provided transport. */
export function requestBytes(wasm, request) {
  return wasm.encode_request(JSON.stringify(request));
}
