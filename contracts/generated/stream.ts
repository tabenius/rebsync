// Generated JSON DTOs; u64 is a checked decimal string, not Number.
export type U64 = string;
export type Id = string;
export type Digest = string;
export type Bytes = string;
export interface RangeRequest {
  grant: Id;
  offset: U64;
  length: U64;
}
export interface RangeReport {
  grant: Id;
  offset: U64;
  length: U64;
  sha256: Digest;
}
export type VerificationError = "invalid-request" | "invalid-state" | "integrity-failed";
export type Frame = { tag: "begin"; value: RangeRequest } | { tag: "data"; value: Bytes } | { tag: "end"; value: RangeReport } | { tag: "failure" };
