//! Generated ABI glue; semantic checks stay in rbq-stream-wire.
use std::cell::RefCell;
use rbq_stream_wire::{Request, Report, Verifier as NativeVerifier};

wit_bindgen::generate!({
    path: "../../contracts/generated/wit",
    world: "verifier-component",
});

use exports::ragbaz::preservation::stream_verification::{
    Frame, Guest, GuestVerifier, RangeReport, RangeRequest, VerificationError, Verifier,
};

struct Component;
struct Session(RefCell<Option<NativeVerifier>>);

fn request(r: RangeRequest) -> Request {
    Request { schema: "rbq.stream-read.v1".into(), grant: r.grant, offset: r.offset, length: r.length }
}
fn report(r: RangeReport) -> Report {
    Report { schema: "rbq.stream-report.v1".into(), grant: r.grant, offset: r.offset, length: r.length, sha256: r.sha256 }
}

impl Guest for Component {
    type Verifier = Session;
    fn start(req: RangeRequest, expected_sha256: String) -> Result<Verifier, VerificationError> {
        let v = NativeVerifier::new_semantic(request(req), Some(&expected_sha256))
            .map_err(|_| VerificationError::InvalidRequest)?;
        Ok(Verifier::new(Session(RefCell::new(Some(v)))))
    }
}

impl GuestVerifier for Session {
    fn accept(&self, item: Frame) -> Result<(), VerificationError> {
        let mut state = self.0.borrow_mut();
        let v = state.as_mut().ok_or(VerificationError::InvalidState)?;
        let result = match item {
            Frame::Begin(r) => v.begin(&request(r)),
            Frame::Data(bytes) => v.data(&bytes, &mut std::io::sink()),
            Frame::End(r) => v.end(report(r), &mut std::io::sink()),
            Frame::Failure => { v.abort(); return Err(VerificationError::InvalidState); }
        };
        result.map_err(|_| VerificationError::IntegrityFailed)
    }
    fn progress(&self) -> u64 {
        self.0.borrow().as_ref().map_or(0, NativeVerifier::progress)
    }
    fn finish(&self) -> Result<RangeReport, VerificationError> {
        let v = self.0.borrow_mut().take().ok_or(VerificationError::InvalidState)?;
        let r = v.finish().map_err(|_| VerificationError::IntegrityFailed)?;
        Ok(RangeReport { grant: r.grant, offset: r.offset, length: r.length, sha256: r.sha256 })
    }
    fn abort(&self) {
        self.0.borrow_mut().take();
    }
}

export!(Component);

// Parse and generate real import-side bindings for the review-stage
// substrate interfaces. No host capabilities are granted by this module.
#[allow(dead_code)]
mod substrate_contract_probe {
    wit_bindgen::generate!({
        path: "../../contracts/proposed/wit",
        world: "substrate-client",
        generate_all,
    });
}
