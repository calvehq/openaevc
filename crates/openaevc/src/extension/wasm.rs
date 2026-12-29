//! T1 extension runner (AEVC-EXT-0016): a `.wasm` artifact runs in-process under `wasmi`.
//!
//! The guest speaks the ordinary framed extension protocol over two imported byte-stream
//! functions, so the host session, deadlines, frame limits and host-call checks are the same
//! as for a process:
//!
//! * `aevc.read(ptr: i32, len: i32) -> i32` copies up to `len` bytes the host sent into guest
//!   memory and returns the count; `0` is end of input, `-1` means the invocation was
//!   cancelled or its deadline passed;
//! * `aevc.write(ptr: i32, len: i32) -> i32` hands `len` bytes of guest memory to the host and
//!   returns `len`, or `-1` when the host stopped listening;
//! * `aevc.artifact_digest(ptr: i32) -> i32` writes the 32-byte SHA-256 of the module the host
//!   is executing (a module cannot embed its own digest; its manifest reports this value, and
//!   registration still rejects a manifest whose digest differs from the bytes).
//!
//! The guest exports `memory` and `aevc_main: () -> ()`. Nothing else is linked: a module that
//! imports anything else (WASI, clocks, sockets) fails to instantiate. Execution is metered in
//! fuel slices; between slices the host stops the guest once the invocation is cancelled, its
//! deadline passes or its total fuel budget is spent. Linear memory is capped. The executed
//! bytes are the bytes whose digest was checked, so the artifact cannot be swapped in between.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use crate::extension::host::WasmLimits;
use wasmi::{
    Caller, Config, Engine, Extern, Linker, Module, Store, StoreLimits, StoreLimitsBuilder,
    TypedResumableCall,
};

/// A running guest. Dropping the session's sender ends its input; [`Guest::cancel`] stops it.
pub(crate) struct Guest {
    cancel: Arc<AtomicBool>,
    /// Receives `()` only when `aevc_main` returned normally; disconnects otherwise.
    finished: Receiver<()>,
}

impl Guest {
    pub(crate) fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// `None` while the guest runs; then whether `aevc_main` returned normally (not a trap,
    /// cancellation, deadline or fuel exhaustion).
    pub(crate) fn exited(&self) -> Option<bool> {
        match self.finished.try_recv() {
            Ok(()) => Some(true),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(false),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
        }
    }
}

struct Io {
    input: Receiver<Vec<u8>>,
    pending: Vec<u8>,
    output: SyncSender<Vec<u8>>,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    max_transfer: usize,
    limits: StoreLimits,
    digest: [u8; 32],
}

fn memory(caller: &Caller<'_, Io>) -> Option<wasmi::Memory> {
    match caller.get_export("memory") {
        Some(Extern::Memory(m)) => Some(m),
        _ => None,
    }
}

fn guest_read(mut caller: Caller<'_, Io>, ptr: i32, len: i32) -> i32 {
    let (Ok(ptr), Ok(len)) = (usize::try_from(ptr), usize::try_from(len)) else {
        return -1;
    };
    let io = caller.data_mut();
    if io.cancel.load(Ordering::SeqCst) {
        return -1;
    }
    if io.pending.is_empty() {
        let Some(left) = io.deadline.checked_duration_since(Instant::now()) else {
            return -1;
        };
        match io.input.recv_timeout(left) {
            Ok(chunk) => io.pending = chunk,
            Err(RecvTimeoutError::Disconnected) => return 0,
            Err(RecvTimeoutError::Timeout) => return -1,
        }
    }
    let n = len.min(io.pending.len()).min(io.max_transfer);
    let chunk: Vec<u8> = io.pending.drain(..n).collect();
    match memory(&caller) {
        Some(m) if m.write(&mut caller, ptr, &chunk).is_ok() => n as i32,
        _ => -1,
    }
}

fn guest_write(caller: Caller<'_, Io>, ptr: i32, len: i32) -> i32 {
    let (Ok(ptr), Ok(n)) = (usize::try_from(ptr), usize::try_from(len)) else {
        return -1;
    };
    if n > caller.data().max_transfer || caller.data().cancel.load(Ordering::SeqCst) {
        return -1;
    }
    let mut buf = vec![0u8; n];
    match memory(&caller) {
        Some(m) if m.read(&caller, ptr, &mut buf).is_ok() => {}
        _ => return -1,
    }
    match caller.data().output.send(buf) {
        Ok(()) => len,
        Err(_) => -1,
    }
}

fn guest_digest(mut caller: Caller<'_, Io>, ptr: i32) -> i32 {
    let Ok(ptr) = usize::try_from(ptr) else {
        return -1;
    };
    let d = caller.data().digest;
    match memory(&caller) {
        Some(m) if m.write(&mut caller, ptr, &d).is_ok() => 32,
        _ => -1,
    }
}

/// Validates and starts `bytes` on a dedicated thread. Frames the host sends on the returned
/// sender reach the guest's `aevc.read`; the guest's `aevc.write` output arrives on the
/// returned receiver, which disconnects when the guest stops for any reason.
/// Host ends of a started guest: input sender, output receiver, cancellation handle.
pub(crate) type Started = (Sender<Vec<u8>>, Receiver<Vec<u8>>, Guest);

/// Stack of the interpreter thread (loop dispatch: `portable-dispatch`, never tail calls, so
/// the native stack does not grow with guest execution).
const GUEST_STACK: usize = 8 * 1024 * 1024;

/// Validates and starts `bytes` on a dedicated thread, which does all interpreter work
/// (compilation included). Frames the host sends on the returned sender reach the guest's
/// `aevc.read`; the guest's `aevc.write` output arrives on the returned receiver, which
/// disconnects when the guest stops for any reason.
/// Elements per guest table. A table lives outside linear memory, so without this bound
/// `table.grow` could allocate host memory far beyond `max_memory` (AEVC-EXT-0016).
const MAX_TABLE_ELEMENTS: usize = 65_536;

fn store_limits(max_memory: usize) -> StoreLimits {
    StoreLimitsBuilder::new()
        .memory_size(max_memory)
        .memories(1)
        .tables(4)
        .table_elements(MAX_TABLE_ELEMENTS)
        .instances(1)
        .build()
}

pub(crate) fn start(
    bytes: &[u8],
    limits: &WasmLimits,
    deadline: Instant,
) -> Result<Started, String> {
    let (to_guest, input) = std::sync::mpsc::channel::<Vec<u8>>();
    // Bounded like the host's frame queue: a guest that outpaces the host blocks in
    // `aevc.write` (ADR 0028).
    let (output, from_guest) =
        std::sync::mpsc::sync_channel::<Vec<u8>>(crate::extension::host::FRAME_QUEUE);
    let (ready_tx, ready) = std::sync::mpsc::channel::<Result<(), String>>();
    let (finished_tx, finished) = std::sync::mpsc::channel::<()>();
    let cancel = Arc::new(AtomicBool::new(false));
    let io = Io {
        input,
        pending: Vec::new(),
        output,
        cancel: cancel.clone(),
        deadline,
        max_transfer: limits.max_transfer,
        digest: *crate::crypto::sha256(bytes).as_bytes(),
        limits: store_limits(limits.max_memory),
    };
    let (bytes, limits) = (bytes.to_vec(), limits.clone());
    thread::Builder::new()
        .name("aevc-wasm-guest".into())
        .stack_size(GUEST_STACK)
        .spawn(move || {
            let setup = || -> Result<_, String> {
                let mut config = Config::default();
                config.consume_fuel(true);
                let engine = Engine::new(&config);
                let module = Module::new(&engine, &bytes)
                    .map_err(|e| format!("invalid WASM module: {e}"))?;
                let mut store = Store::new(&engine, io);
                store.limiter(|io| &mut io.limits);
                let mut linker = Linker::<Io>::new(&engine);
                linker
                    .func_wrap("aevc", "read", guest_read)
                    .and_then(|l| l.func_wrap("aevc", "write", guest_write))
                    .and_then(|l| l.func_wrap("aevc", "artifact_digest", guest_digest))
                    .map_err(|e| e.to_string())?;
                store
                    .set_fuel(limits.fuel_slice)
                    .map_err(|e| e.to_string())?;
                let instance = linker
                    .instantiate_and_start(&mut store, &module)
                    .map_err(|e| format!("WASM module cannot be instantiated: {e}"))?;
                let main = instance
                    .get_typed_func::<(), ()>(&store, "aevc_main")
                    .map_err(|e| format!("WASM module does not export aevc_main: {e}"))?;
                Ok((store, main))
            };
            let (mut store, main) = match setup() {
                Ok(v) => {
                    let _ = ready_tx.send(Ok(()));
                    v
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            let mut spent = 0u64;
            let mut call = main.call_resumable(&mut store, ());
            loop {
                match call {
                    Ok(TypedResumableCall::OutOfFuel(r)) => {
                        spent = spent.saturating_add(limits.fuel_slice);
                        if cancel_requested(&store)
                            || Instant::now() >= deadline
                            || spent >= limits.max_fuel
                        {
                            return;
                        }
                        if store.set_fuel(limits.fuel_slice).is_err() {
                            return;
                        }
                        call = r.resume(&mut store);
                    }
                    Ok(TypedResumableCall::Finished(())) => {
                        let _ = finished_tx.send(());
                        return;
                    }
                    // Trapped or a host error: the guest is done; dropping the store
                    // disconnects its output.
                    _ => return,
                }
            }
        })
        .map_err(|e| format!("cannot start the WASM runner: {e}"))?;
    let left = deadline.saturating_duration_since(Instant::now());
    match ready.recv_timeout(left) {
        Ok(Ok(())) => Ok((to_guest, from_guest, Guest { cancel, finished })),
        Ok(Err(e)) => Err(e),
        Err(_) => {
            cancel.store(true, Ordering::SeqCst);
            Err("the WASM module did not start before the deadline".into())
        }
    }
}

fn cancel_requested(store: &Store<Io>) -> bool {
    store.data().cancel.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(module (table 0 funcref) (func (export "f") (param i32) (result i32)
    ///   ref.null func local.get 0 table.grow 0))`
    const TABLE_GROW: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01,
        0x7f, 0x03, 0x02, 0x01, 0x00, 0x04, 0x04, 0x01, 0x70, 0x00, 0x00, 0x07, 0x05, 0x01, 0x01,
        0x66, 0x00, 0x00, 0x0a, 0x0b, 0x01, 0x09, 0x00, 0xd0, 0x70, 0x20, 0x00, 0xfc, 0x0f, 0x00,
        0x0b,
    ];

    #[test]
    fn table_growth_is_bounded() {
        let engine = Engine::new(&Config::default());
        let module = Module::new(&engine, TABLE_GROW).unwrap();
        let mut store = Store::new(&engine, store_limits(64 << 20));
        store.limiter(|l| l);
        let instance = Linker::new(&engine)
            .instantiate_and_start(&mut store, &module)
            .unwrap();
        let grow = instance.get_typed_func::<i32, i32>(&store, "f").unwrap();
        assert_eq!(
            grow.call(&mut store, 1_000).unwrap(),
            0,
            "a small table grows"
        );
        // 30 million elements took about 120 MiB of host memory without the bound.
        assert_eq!(grow.call(&mut store, 30_000_000).unwrap(), -1);
        let past = (MAX_TABLE_ELEMENTS - 1_000 + 1) as i32;
        assert_eq!(
            grow.call(&mut store, past).unwrap(),
            -1,
            "one past the bound"
        );
        assert_eq!(
            grow.call(&mut store, past - 1).unwrap(),
            1_000,
            "up to the bound"
        );
    }
}
