//! Extension-side helper: implement [`Extension`] and call [`serve`] from `main`.

use std::io::{BufReader, Read, Write};

use crate::protocol::{Digest, ExtensionManifest, HostCapability};
use serde_json::Value;

use crate::extension::wire::{
    read_frame, write_frame, ExtensionMessage, HostCall, HostMessage, Operation, StreamLimits,
    WireError,
};

/// Maximum frame an extension built with this helper accepts from the host.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;

pub trait Extension {
    fn manifest(&self) -> ExtensionManifest;
    fn handle(&mut self, op: Operation, host: &mut HostContext<'_>) -> Result<Value, WireError>;
}

/// Handle for making host calls during one invocation.
pub struct HostContext<'a> {
    invocation: u64,
    next_call: u64,
    granted: Vec<HostCapability>,
    input: &'a mut dyn Read,
    output: &'a mut dyn Write,
    stream: Option<OutStream>,
}

/// Sending side of a `bounded_stream` output (ADR 0028).
struct OutStream {
    limits: StreamLimits,
    seq: u64,
    total: u64,
    hash: sha2::Sha256,
}

impl std::fmt::Debug for HostContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostContext")
            .field("invocation", &self.invocation)
            .finish()
    }
}

impl HostContext<'_> {
    pub fn granted(&self) -> &[HostCapability] {
        &self.granted
    }

    /// Bounds of this invocation's output stream; `None` unless the operation is a
    /// `bounded_stream` operation.
    pub fn stream_limits(&self) -> Option<StreamLimits> {
        self.stream.as_ref().map(|s| s.limits)
    }

    /// Appends `bytes` to the output stream, split into chunks of at most `max_chunk`, waiting
    /// for the host's ack after each chunk (stop-and-wait flow control). Fails with code
    /// `cancelled` when the host cancels; returning that error from the handler is the
    /// cancellation ack. The stream is ended automatically when the handler returns `Ok`.
    pub fn emit(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        use base64::Engine as _;
        use sha2::Digest as _;
        let invocation = self.invocation;
        let st = self
            .stream
            .as_mut()
            .ok_or_else(|| WireError::new("protocol", "this operation has no output stream"))?;
        for chunk in bytes.chunks(st.limits.max_chunk.max(1) as usize) {
            if st.total + chunk.len() as u64 > st.limits.max_total {
                return Err(WireError::new("quota", "output stream quota exceeded"));
            }
            let seq = st.seq;
            write_frame(
                self.output,
                &ExtensionMessage::StreamChunk {
                    id: invocation,
                    seq,
                    data: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(chunk),
                },
            )
            .map_err(|e| WireError::new("io", e.to_string()))?;
            match read_frame::<HostMessage, _>(self.input, MAX_FRAME) {
                Ok(Some(HostMessage::StreamAck { id, seq: s })) if id == invocation && s == seq => {
                }
                Ok(Some(HostMessage::Cancel { id })) if id == invocation => {
                    return Err(WireError::new("cancelled", "the host cancelled the stream"));
                }
                _ => return Err(WireError::new("protocol", "unexpected host message")),
            }
            st.hash.update(chunk);
            st.total += chunk.len() as u64;
            st.seq += 1;
        }
        Ok(())
    }

    /// Sends a host call and waits for its result.
    pub fn call(&mut self, request: HostCall) -> Result<Value, WireError> {
        self.next_call += 1;
        let call = self.next_call;
        write_frame(
            self.output,
            &ExtensionMessage::HostCall {
                invocation: self.invocation,
                call,
                request,
            },
        )
        .map_err(|e| WireError::new("io", e.to_string()))?;
        match read_frame::<HostMessage, _>(self.input, MAX_FRAME) {
            Ok(Some(HostMessage::HostResult {
                invocation,
                call: c,
                ok,
                error,
            })) if invocation == self.invocation && c == call => match (ok, error) {
                (Some(v), None) => Ok(v),
                (_, Some(e)) => Err(e),
                (None, None) => Err(WireError::new("protocol", "empty host result")),
            },
            _ => Err(WireError::new("protocol", "unexpected host message")),
        }
    }
}

/// The artifact digest for `ExtensionManifest::artifact_digest`: the digest the host verified
/// and passed in `AEVC_ARTIFACT_DIGEST` (AEVC-EXT-0021), so startup does not re-read the
/// executable; otherwise (an older host, or no host) the SHA-256 of the running executable.
/// The host compares the manifest with its own verification either way.
pub fn self_artifact_digest() -> Digest {
    if let Some(d) = std::env::var(crate::extension::artifact::ARTIFACT_DIGEST_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return d;
    }
    std::env::current_exe()
        .and_then(std::fs::read)
        .map(|b| crate::crypto::sha256(&b))
        .unwrap_or(Digest::ZERO)
}

/// Runs the extension protocol on stdin/stdout until shutdown or end of input.
pub fn serve(mut ext: impl Extension) -> std::process::ExitCode {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = BufReader::new(stdin.lock());
    let mut output = stdout.lock();
    match serve_on(&mut ext, &mut input, &mut output) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("extension protocol error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Protocol loop over arbitrary streams (testable without a process).
pub fn serve_on(
    ext: &mut dyn Extension,
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(), String> {
    match read_frame::<HostMessage, _>(input, MAX_FRAME).map_err(|e| e.to_string())? {
        Some(HostMessage::Hello { .. }) => {}
        None => return Ok(()),
        _ => return Err("expected hello".into()),
    }
    let manifest = ext.manifest();
    let (protocol, contract) = (manifest.protocol, manifest.contract);
    write_frame(
        output,
        &ExtensionMessage::Hello {
            manifest,
            protocol,
            contract,
        },
    )
    .map_err(|e| e.to_string())?;
    loop {
        match read_frame::<HostMessage, _>(input, MAX_FRAME).map_err(|e| e.to_string())? {
            None | Some(HostMessage::Shutdown {}) => return Ok(()),
            Some(HostMessage::Invoke {
                id,
                granted,
                operation,
                stream,
                ..
            }) => {
                let mut host = HostContext {
                    invocation: id,
                    next_call: 0,
                    granted,
                    input: &mut *input,
                    output: &mut *output,
                    stream: stream.map(|limits| OutStream {
                        limits,
                        seq: 0,
                        total: 0,
                        hash: <sha2::Sha256 as sha2::Digest>::new(),
                    }),
                };
                let result = ext.handle(operation, &mut host);
                let ended = host.stream.take();
                let reply = match result {
                    Ok(v) => {
                        if let Some(st) = ended {
                            use sha2::Digest as _;
                            write_frame(
                                output,
                                &ExtensionMessage::StreamEnd {
                                    id,
                                    chunks: st.seq,
                                    total_length: st.total,
                                    digest: Digest::sha256(st.hash.finalize().into()),
                                },
                            )
                            .map_err(|e| e.to_string())?;
                        }
                        ExtensionMessage::Result { id, output: v }
                    }
                    Err(e) => ExtensionMessage::Error { id, error: e },
                };
                write_frame(output, &reply).map_err(|e| e.to_string())?;
            }
            Some(HostMessage::Cancel { .. }) => {}
            Some(_) => return Err("unexpected host message".into()),
        }
    }
}

#[cfg(test)]
mod digest_tests {
    #[test]
    fn the_host_verified_digest_is_used_without_reading_the_executable() {
        let d = crate::crypto::sha256(b"host-verified");
        std::env::set_var(
            crate::extension::artifact::ARTIFACT_DIGEST_ENV,
            d.to_string(),
        );
        assert_eq!(super::self_artifact_digest(), d);
        std::env::set_var(crate::extension::artifact::ARTIFACT_DIGEST_ENV, "garbage");
        let own = crate::crypto::sha256(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        assert_eq!(
            super::self_artifact_digest(),
            own,
            "an unusable value falls back"
        );
        std::env::remove_var(crate::extension::artifact::ARTIFACT_DIGEST_ENV);
    }
}
