//// Generated JSON DTOs. Validate decimal u64 and base64 at boundaries.
pub type RangeRequest {
  RangeRequest(
    grant: String,
    offset: String,
    length: String,
  )
}
pub type RangeReport {
  RangeReport(
    grant: String,
    offset: String,
    length: String,
    sha256: String,
  )
}
pub type VerificationError {
  VerificationErrorInvalidRequest
  VerificationErrorInvalidState
  VerificationErrorIntegrityFailed
}
pub type Frame {
  FrameBegin(RangeRequest)
  FrameData(String)
  FrameEnd(RangeReport)
  FrameFailure
}
