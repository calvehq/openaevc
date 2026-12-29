//! OpenAEVC reference runtime: the sole authoritative mutation boundary.
//!
//! Every command and query — embedded or via the daemon — enters through [`Runtime::execute`]
//! or [`Runtime::query`], which run one admission path: protocol version, envelope signature
//! against the caller's registered key, freshness window, replay/idempotency, then per-command
//! authorization. A command's state changes, immutable objects, journal events, receipt and
//! replay record are committed as one atomic store batch.
//!
//! ponytail: one global lock serializes commands and queries; per-namespace locks if throughput
//! matters.
#![forbid(unsafe_code)]

pub(crate) mod derived;
mod inspect;
pub use derived::{index_drop, index_rebuild, index_status, index_verify};
mod ext;
mod handlers;
mod locks;
mod metrics;
mod queries;
mod records;
mod recovery;
pub mod replay;
pub mod reserved;
mod tx;
mod view;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::authority::{authorize, resolve_caller, Authorization, Request};
use crate::core::request::SignedRequest;
use crate::core::{Clock, IdGenerator, IdGeneratorExt, ImmutableObject};
use crate::crypto::Signer;
use crate::protocol::{
    err, Command, CommandEnvelope, CommandReceipt, CommandResult, Digest, Envelope, ErrorCode,
    Event, EventFilter, ImplementationInfo, Namespace, NamespaceId, ObjectKind, Principal,
    PrincipalId, PrincipalKind, ProtocolError, PublicKey, Query, QueryEnvelope, Receipt, RequestId,
    ResourceRef, RuntimeInfo, RuntimeInstanceId, Timestamp, SUPPORTED_CONTRACT, SUPPORTED_PROTOCOL,
};
use crate::store::{RequestRecord, Store};
use serde::Serialize;
use serde_json::Value;

use crate::runtime::tx::Tx;
use crate::runtime::view::NsView;

pub use metrics::Metrics;

pub type Result<T> = std::result::Result<T, ProtocolError>;

/// A runtime administrator: may create Namespaces. Configured out of band.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admin {
    pub id: PrincipalId,
    pub public_key: PublicKey,
}

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub admins: Vec<Admin>,
    /// Accepted clock skew / replay window for request envelopes.
    pub replay_window_ms: u64,
    /// Retention horizon R for request records (AEVC-AUTH-0008): an identical envelope retried
    /// within R returns its stored receipt; a request ID older than R is refused. At least twice
    /// the replay window.
    pub request_retention_ms: u64,
    /// Per-caller quota on retained request records (AEVC-AUTH-0008): a new command from a caller
    /// at the quota fails with `RESOURCE_LIMIT` until pruning frees records.
    pub max_requests_per_caller: u64,
    /// A signed journal checkpoint is written every this many events per Namespace.
    pub checkpoint_interval: u64,
    /// Record `authorization.denied` events for authenticated denials.
    pub audit_denials: bool,
    /// Execution lease duration.
    pub lease_ms: u64,
    pub heartbeat_interval_ms: u64,
    /// Directories extension entrypoints may be registered from.
    pub extension_dirs: Vec<PathBuf>,
    /// Protocol budget of one extension exchange, from its `hello` until it completes.
    pub extension_deadline_ms: u64,
    /// Startup budget of an extension process, from spawning until its `hello` (ADR 0037).
    pub extension_startup_ms: u64,
    /// Host-side preflight budget of one invocation: waiting for a verification slot and
    /// verifying the artifact, before the startup budget (ADR 0037).
    pub extension_preflight_ms: u64,
    /// Bounds of concurrent artifact verifications and of those waiting (ADR 0037).
    pub extension_verify: crate::extension::artifact::VerifyLimits,
    pub max_extension_frame: usize,
    /// Upper bound for paginated query results.
    pub max_page: u32,
    /// Largest query answer, in bytes of its JSON encoding (AEVC-QRY-0009). A larger answer
    /// fails `RESOURCE_LIMIT`; it is never truncated.
    pub max_query_response_bytes: usize,
    /// Journal events one `ListEventPage` reads at most (AEVC-QRY-0008).
    pub max_event_scan: u32,
    /// Host-selected extension runner (AEVC-EXT-0015).
    pub extension_runner: crate::extension::host::Runner,
    /// Operations (`validate_effect`, `apply_effect`, `verify`, `evaluate`, `compose`) that may
    /// only run under a confining runner; with an unconfined runner they fail
    /// `SANDBOX_UNAVAILABLE` (no fallback).
    pub confinement_required: Vec<String>,
    /// OS resource limits for native extension processes (AEVC-EXT-0015); `None`: none beyond
    /// the deadline and frame limits.
    pub extension_quota: Option<crate::extension::host::NativeQuota>,
    /// Extension-defined operations this host can invoke, as `namespace/name@contract_version`
    /// (AEVC-EXT-0017, ADR 0028). Only an embedder that invokes them through
    /// `extension::host::invoke_operation` offers any; the daemon offers none.
    pub offered_operations: Vec<String>,
    /// Commands that may hold or await one Namespace's writer lock; one more fails with
    /// `RESOURCE_LIMIT` (backpressure; D7, ADR 0026).
    pub max_namespace_queue: usize,
    /// Largest `blob_manifest` `total_length` admitted (AEVC-XCH-0005; default 4 GiB, never
    /// more than `chunk_size × 65 536`).
    pub max_blob_total_length: u64,
    /// Requests one authenticated caller may have in flight per Namespace; one more is refused
    /// for overload before its authorization is evaluated (`RESOURCE_LIMIT`; ADR 0026).
    pub max_inflight_per_principal: usize,
    /// Requests in flight per Namespace across all callers (same overload refusal beyond).
    pub max_inflight_per_namespace: usize,
    /// Bytes one principal's staging sessions may reserve per Namespace (AEVC-XCH-0007).
    pub max_staged_bytes_per_principal: u64,
    /// A staging session expires this long after its last activity (AEVC-XCH-0007).
    pub staging_window_ms: u64,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        RuntimeConfig {
            admins: vec![],
            replay_window_ms: 300_000,
            request_retention_ms: 7 * 24 * 3600 * 1000,
            max_requests_per_caller: 1_000_000,
            checkpoint_interval: 1000,
            audit_denials: true,
            lease_ms: 30_000,
            heartbeat_interval_ms: 10_000,
            extension_dirs: vec![],
            extension_deadline_ms: 10_000,
            extension_startup_ms: 10_000,
            extension_preflight_ms: 120_000,
            extension_verify: Default::default(),
            max_extension_frame: 4 * 1024 * 1024,
            max_page: 1000,
            max_query_response_bytes: 64 * 1024 * 1024,
            max_event_scan: 10_000,
            extension_runner: crate::extension::host::Runner::Unconfined,
            confinement_required: vec![],
            extension_quota: None,
            offered_operations: vec![],
            max_namespace_queue: 64,
            max_blob_total_length: 4 << 30,
            max_inflight_per_principal: 64,
            max_inflight_per_namespace: 1024,
            max_staged_bytes_per_principal: 8 << 30,
            staging_window_ms: 24 * 3600 * 1000,
        }
    }
}

/// External dependencies. Deterministic implementations make the runtime reproducible in tests.
pub struct RuntimeDeps {
    pub store: Arc<dyn Store>,
    pub clock: Arc<dyn Clock>,
    pub ids: Arc<dyn IdGenerator>,
    /// Runtime key: signs receipts and journal checkpoints.
    pub signer: Arc<dyn Signer>,
    /// Stable principal ID recorded as creator of runtime-signed objects.
    pub runtime_principal: PrincipalId,
}

impl std::fmt::Debug for RuntimeDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeDeps")
            .field("runtime_principal", &self.runtime_principal)
            .finish_non_exhaustive()
    }
}

pub(crate) struct Shared {
    pub store: Arc<dyn Store>,
    pub clock: Arc<dyn Clock>,
    pub ids: Arc<dyn IdGenerator>,
    pub signer: Arc<dyn Signer>,
    pub runtime_principal: PrincipalId,
    pub instance: RuntimeInstanceId,
    pub config: RuntimeConfig,
    pub notify: tokio::sync::watch::Sender<u64>,
    pub metrics: Metrics,
    /// Verified copies of pinned native extension artifacts (AEVC-EXT-0021); removed with the
    /// runtime.
    pub exec_cache: Arc<crate::extension::artifact::ExecCache>,
}

/// Authenticated request context handed to handlers.
#[derive(Debug, Clone)]
pub(crate) struct Ctx {
    /// Effective principal (the ACTOR when `act_as` was used).
    pub principal: PrincipalId,
    /// Authenticated key principal that signed the request.
    pub caller: PrincipalId,
    pub roots: Vec<PrincipalId>,
    pub request_id: RequestId,
}

/// Authenticated event subscription (see [`Runtime::subscribe`]).
#[derive(Debug, Clone)]
pub struct Subscription {
    filter: EventFilter,
    ctx: Ctx,
}

impl Subscription {
    /// Sequence of the last event examined.
    pub fn cursor(&self) -> crate::protocol::Sequence {
        self.filter.after
    }

    pub fn namespace(&self) -> NamespaceId {
        self.filter.namespace
    }

    /// Resume point, e.g. from an SSE `Last-Event-ID`.
    pub fn set_cursor(&mut self, after: crate::protocol::Sequence) {
        self.filter.after = after;
    }
}

pub struct Runtime {
    shared: Shared,
    /// Runtime-wide state and consistent reads; released during extension processes (`locks`).
    lock: Mutex<()>,
    /// Per-Namespace writer locks, always taken before `lock`.
    ns_locks: locks::NamespaceLocks,
    last_prune: Mutex<Option<Timestamp>>,
    /// Cached retained-request counts per caller (quota); cleared whenever records are pruned.
    request_counts: Mutex<std::collections::HashMap<PrincipalId, u64>>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("instance", &self.shared.instance)
            .finish_non_exhaustive()
    }
}

fn is_authority_error(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::Forbidden | ErrorCode::CapabilityExpired | ErrorCode::CapabilityRevoked
    )
}

impl Runtime {
    /// Opens the runtime over a store and runs startup recovery (spec/recovery.md). Fails closed
    /// if authoritative state integrity cannot be established.
    pub fn open(deps: RuntimeDeps, config: RuntimeConfig) -> Result<Self> {
        const OPERATIONS: &[&str] = &[
            "validate_effect",
            "apply_effect",
            "verify",
            "evaluate",
            "compose",
        ];
        if config.max_page == 0 {
            // `limit` is clamped to `1..=max_page`; zero would leave no valid page size.
            return Err(err::invalid("max_page must be at least 1"));
        }
        if let Some(op) = config
            .confinement_required
            .iter()
            .find(|o| !OPERATIONS.contains(&o.as_str()))
        {
            return Err(err::invalid(format!(
                "confinement_required names unknown operation {op:?}"
            )));
        }
        if let crate::extension::host::Runner::Bubblewrap { program } = &config.extension_runner {
            if !program.is_file() {
                return Err(ProtocolError::new(
                    ErrorCode::SandboxUnavailable,
                    "the configured bubblewrap runner is not installed",
                ));
            }
        }
        if let Some(q) = &config.extension_quota {
            if !q.prlimit.is_file() {
                return Err(ProtocolError::new(
                    ErrorCode::SandboxUnavailable,
                    "extension quotas are configured but prlimit is not installed",
                ));
            }
        }
        if config.request_retention_ms < config.replay_window_ms.saturating_mul(2) {
            return Err(err::invalid(
                "request_retention_ms must be at least twice replay_window_ms",
            ));
        }
        let ns_locks = locks::NamespaceLocks::new(
            config.max_namespace_queue,
            config.max_inflight_per_principal,
            config.max_inflight_per_namespace,
        );
        let exec_cache = Arc::new(crate::extension::artifact::ExecCache::with_limits(
            config.extension_verify,
        ));
        let shared = Shared {
            instance: deps.ids.next(),
            store: deps.store,
            clock: deps.clock,
            ids: deps.ids,
            signer: deps.signer,
            runtime_principal: deps.runtime_principal,
            config,
            notify: tokio::sync::watch::channel(0).0,
            metrics: Metrics::default(),
            exec_cache,
        };
        let rt = Runtime {
            shared,
            lock: Mutex::new(()),
            ns_locks,
            last_prune: Mutex::new(None),
            request_counts: Mutex::new(std::collections::HashMap::new()),
        };
        {
            let _g = rt.guard()?;
            recovery::startup(&rt.shared)?;
        }
        Ok(rt)
    }

    fn gate(&self, writer_of: Option<NamespaceId>) -> Result<locks::Gate<'_>> {
        locks::Gate::new(&self.lock, &self.ns_locks, writer_of)
    }

    fn guard(&self) -> Result<MutexGuard<'_, ()>> {
        self.lock
            .lock()
            .map_err(|_| err::internal("runtime lock poisoned"))
    }

    /// Namespaces whose aggregate state is not covered by startup verification because they
    /// have no genesis (created before v0.2, not yet migrated; AEVC-REC-0006).
    pub fn unverified_namespaces(&self) -> Result<Vec<NamespaceId>> {
        let store = self.shared.store.as_ref();
        let mut out = vec![];
        for ns in store.namespaces()? {
            if !crate::store::has_genesis(store, &ns)? {
                out.push(ns);
            }
        }
        Ok(out)
    }

    pub fn info(&self) -> RuntimeInfo {
        RuntimeInfo {
            protocol: SUPPORTED_PROTOCOL,
            contract: SUPPORTED_CONTRACT,
            implementation: ImplementationInfo {
                name: "openaevc-runtime".into(),
                version: env!("CARGO_PKG_VERSION").into(),
            },
            runtime_instance: self.shared.instance,
            runtime_key: self.shared.signer.public_key(),
            replay_window_ms: self.shared.config.replay_window_ms,
        }
    }

    pub fn config(&self) -> &RuntimeConfig {
        &self.shared.config
    }

    /// Receives a new value after every commit (event-stream wake-ups).
    pub fn subscribe_notifications(&self) -> tokio::sync::watch::Receiver<u64> {
        self.shared.notify.subscribe()
    }

    /// The envelope's version must be supported, and a request sent at an earlier version may
    /// use only what that version defines (AEVC-VER-0006): `feature` names a later addition.
    fn check_version<T: Serialize>(
        env: &Envelope<T>,
        feature: fn(&Value) -> Option<String>,
    ) -> Result<()> {
        if !SUPPORTED_PROTOCOL.contains(env.protocol_version) {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolVersionUnsupported,
                format!(
                    "protocol {} is not supported (supported {}..={})",
                    env.protocol_version, SUPPORTED_PROTOCOL.min, SUPPORTED_PROTOCOL.max
                ),
            ));
        }
        if env.protocol_version < crate::protocol::PROTOCOL_0_2 {
            if let Some(f) = feature(&crate::canonical::to_value(&env.body)?) {
                return Err(ProtocolError::new(
                    ErrorCode::ProtocolVersionUnsupported,
                    format!(
                        "{f} requires protocol {}; the request was sent as {}",
                        crate::protocol::PROTOCOL_0_2,
                        env.protocol_version
                    ),
                ));
            }
        }
        Ok(())
    }

    /// A response to a request sent at `version` never carries an object stamped above it
    /// (AEVC-VER-0007): such an object cannot be represented there, so the request fails.
    fn representable(version: crate::protocol::ProtocolVersion, result: Value) -> Result<Value> {
        match crate::protocol::compat::object_above(&result, version) {
            None => Ok(result),
            Some((digest, stamp)) => Err(ProtocolError::new(
                ErrorCode::ProtocolVersionUnsupported,
                format!(
                    "object {digest} is a protocol {stamp} object and cannot be represented under protocol {version}"
                ),
            )),
        }
    }

    /// Authenticates a namespaced envelope: namespace exists, caller key signature, actor link,
    /// freshness window.
    fn authenticate<T: Serialize + serde::de::DeserializeOwned>(
        &self,
        req: &SignedRequest<T>,
        gate: &locks::Gate<'_>,
        admission: &mut Option<locks::Admission>,
    ) -> Result<(NamespaceId, Ctx)> {
        let env = &req.envelope;
        let ns = env
            .namespace
            .ok_or_else(|| err::invalid("request envelope has no namespace"))?;
        let probe = Tx::new(&self.shared, ns, self.shared.runtime_principal)?;
        let namespace: Namespace = probe
            .peek(records::NAMESPACE, &ns.to_string())?
            // Unauthenticated callers learn nothing about which Namespaces exist.
            .ok_or_else(|| err::unauthorized(format!("unknown namespace {ns} or caller")))?;
        let view = NsView {
            tx: &probe,
            roots: namespace.root_principals.clone(),
        };
        let caller = view_principal(&view, env.caller)?;
        let key = caller
            .public_key
            .ok_or_else(|| err::unauthorized("caller has no key"))?;
        req.verify(&key)?;
        // Admission: after the caller is authenticated, before any authorization outcome
        // exists, so an overload refusal reveals none and records nothing (ADR 0026).
        if admission.is_none() {
            *admission = Some(self.ns_locks.admit(ns, env.caller).inspect_err(|_| {
                self.shared.metrics.overload_rejection();
            })?);
        }
        let effective = match resolve_caller(&view, env.caller, env.act_as) {
            Ok(p) => p,
            Err(e) => {
                // Authenticated but not allowed to act as the named actor (AEVC-AUTH-0007).
                let ctx = Ctx {
                    principal: env.caller,
                    caller: env.caller,
                    roots: namespace.root_principals.clone(),
                    request_id: env.request_id,
                };
                drop(probe);
                return self.audited(gate, ns, &ctx, "act_as", Err(e));
            }
        };
        Ok((
            ns,
            Ctx {
                principal: effective.id,
                caller: env.caller,
                roots: namespace.root_principals,
                request_id: env.request_id,
            },
        ))
    }

    /// Freshness of an envelope that is not a recorded retry (AEVC-AUTH-0005, AEVC-AUTH-0008):
    /// `issued_at` within the replay window, not expired, and the request ID's UUIDv7 time
    /// within the replay window of `issued_at`.
    fn check_fresh<T>(&self, env: &Envelope<T>) -> Result<()> {
        let window = self.shared.config.replay_window_ms;
        crate::authority::check_freshness(
            self.shared.clock.now(),
            env.issued_at,
            env.expires_at,
            window,
        )?;
        let minted = request_id_millis(&env.request_id);
        let issued = env.issued_at.unix_nanos() / 1_000_000;
        if (i128::from(minted) - issued).unsigned_abs() > u128::from(window) {
            return Err(ProtocolError::new(
                ErrorCode::ReplayDetected,
                "request_id time is outside the replay window of issued_at",
            ));
        }
        Ok(())
    }

    /// Replay protection and idempotency (AEVC-AUTH-0006, AEVC-AUTH-0008). Looked up before
    /// freshness: an identical envelope recorded within the retention horizon returns its
    /// original receipt and is never re-executed; a different envelope with a recorded request
    /// ID is `REPLAY_DETECTED`. An unrecorded request ID older than the horizon is refused with
    /// `outcome_unknown` (its record may have been pruned); otherwise the envelope must be fresh
    /// and its nonce unused.
    fn check_replay(
        &self,
        env: &CommandEnvelope,
        digest: Digest,
    ) -> Result<Option<CommandReceipt>> {
        let store = &self.shared.store;
        if let Some(rec) = store.get_request(&env.caller, &env.request_id)? {
            if rec.envelope_digest != digest {
                return Err(ProtocolError::new(
                    ErrorCode::ReplayDetected,
                    "request_id reused with a different request",
                ));
            }
            let receipt_digest = rec
                .receipt
                .ok_or_else(|| err::internal("request record without receipt"))?;
            let obj = store
                .get_object(&receipt_digest)?
                .ok_or_else(|| err::integrity("receipt object missing"))?;
            let r: Receipt = obj.body()?;
            return Ok(Some(CommandReceipt {
                receipt: receipt_digest,
                request_id: r.request_id,
                result: r.result,
                first_seq: r.first_seq,
                last_seq: r.last_seq,
            }));
        }
        let now_ms = self.shared.clock.now().unix_nanos() / 1_000_000;
        let horizon = now_ms - i128::from(self.shared.config.request_retention_ms);
        if i128::from(request_id_millis(&env.request_id)) < horizon {
            return Err(ProtocolError::new(
                ErrorCode::ReplayDetected,
                "request_id is older than the retention horizon; its outcome cannot be established by replay",
            )
            .with_outcome_unknown());
        }
        self.check_fresh(env)?;
        if store.nonce_used(&env.caller, &env.nonce)? {
            return Err(ProtocolError::new(
                ErrorCode::ReplayDetected,
                "nonce already used",
            ));
        }
        Ok(None)
    }

    /// Deletes request records that can no longer be replayed (AEVC-AUTH-0008, D3): a record
    /// is dropped once `issued_at` is older than now − R − window, so its request-ID time is
    /// older than the horizon and any retry is refused, never re-executed. Runs at most once per
    /// replay window, from commands and maintenance ticks.
    fn prune_requests(&self) -> Result<()> {
        let now = self.shared.clock.now();
        let window = self.shared.config.replay_window_ms;
        {
            let mut last = self
                .last_prune
                .lock()
                .map_err(|_| err::internal("prune lock poisoned"))?;
            if last.is_some_and(|t| t.millis_until(now) < i128::from(window)) {
                return Ok(());
            }
            *last = Some(now);
        }
        let keep_ms = self.shared.config.request_retention_ms + window;
        let before = Timestamp::from_unix_nanos(now.unix_nanos() - i128::from(keep_ms) * 1_000_000);
        self.shared.store.prune_requests(before)?;
        self.request_counts
            .lock()
            .map_err(|_| err::internal("quota lock poisoned"))?
            .clear();
        Ok(())
    }

    /// Per-caller request-record quota (AEVC-AUTH-0008). Checked only for requests that will
    /// add a record (identical-envelope retries return before this).
    fn check_quota(&self, caller: &PrincipalId) -> Result<()> {
        let mut counts = self
            .request_counts
            .lock()
            .map_err(|_| err::internal("quota lock poisoned"))?;
        let n = match counts.get(caller) {
            Some(n) => *n,
            None => {
                let n = self.shared.store.count_requests(caller)?;
                counts.insert(*caller, n);
                n
            }
        };
        if n >= self.shared.config.max_requests_per_caller {
            return Err(ProtocolError::new(
                ErrorCode::ResourceLimit,
                "the caller has reached its quota of retained request records; retry after they age out",
            ));
        }
        Ok(())
    }

    fn count_request(&self, caller: &PrincipalId) {
        if let Ok(mut counts) = self.request_counts.lock() {
            if let Some(n) = counts.get_mut(caller) {
                *n += 1;
            }
        }
    }

    /// Executes a signed command envelope.
    pub fn execute(&self, env: CommandEnvelope) -> Result<CommandReceipt> {
        self.execute_inner(SignedRequest::from_envelope(env)?, None)
    }

    /// Executes a signed command envelope received as a JSON-model value (transports). The
    /// signature is verified over the canonical encoding of exactly this value.
    pub fn execute_value(&self, v: Value) -> Result<CommandReceipt> {
        self.execute_inner(SignedRequest::from_value(v)?, None)
    }

    /// Executes a `PutImmutableObject` whose signed envelope carries an empty `bytes` field and
    /// whose object bytes travel separately (e.g. an HTTP `PUT /v1/objects/{digest}` body). The
    /// signature covers the digest; the bytes are verified against it.
    pub fn execute_with_payload(
        &self,
        env: CommandEnvelope,
        payload: Vec<u8>,
    ) -> Result<CommandReceipt> {
        self.execute_with_payload_value(crate::canonical::to_value(&env)?, payload)
    }

    /// [`Runtime::execute_with_payload`] for an envelope received as a value.
    pub fn execute_with_payload_value(&self, v: Value, payload: Vec<u8>) -> Result<CommandReceipt> {
        let req = SignedRequest::<Command>::from_value(v)?;
        match &req.envelope.body {
            Command::PutImmutableObject { bytes, .. } if bytes.is_empty() => self.execute_inner(req, Some(payload)),
            _ => Err(err::invalid("a separate payload is only accepted for PutImmutableObject with empty inline bytes")),
        }
    }

    /// Runtime counters.
    pub fn metrics(&self) -> &Metrics {
        &self.shared.metrics
    }

    /// Host-side artifact verification counters and current load (ADR 0037).
    pub fn artifact_verification(&self) -> crate::extension::artifact::VerifyStats {
        self.shared.exec_cache.stats()
    }

    fn execute_inner(
        &self,
        req: SignedRequest<Command>,
        payload: Option<Vec<u8>>,
    ) -> Result<CommandReceipt> {
        let name = req.envelope.body.name();
        let r = self.execute_locked(req, payload);
        self.shared
            .metrics
            .command(name, r.as_ref().map_or_else(|e| e.code.as_str(), |_| "ok"));
        r
    }

    fn execute_locked(
        &self,
        req: SignedRequest<Command>,
        payload: Option<Vec<u8>>,
    ) -> Result<CommandReceipt> {
        Self::check_version(&req.envelope, crate::protocol::compat::command_feature_0_2)?;
        let digest = req.digest();
        if let Command::CreateNamespace { .. } = req.envelope.body {
            let _gate = self.gate(None)?;
            return self.execute_admin(req, digest);
        }
        // Authenticate before queueing for the Namespace's writer lock, so unauthenticated
        // requests never occupy its bounded queue; then again under the lock (authoritative:
        // the caller's principal or grants may change while it waits).
        // The read-only replay, freshness and quota checks also run first, so stale, replayed
        // or over-quota requests never queue either. A completed request's receipt is durable,
        // so it is returned without queueing.
        let mut admission = None;
        let (ns, payloads) = {
            let gate = self.gate(None)?;
            let (ns, ctx) = self.authenticate(&req, &gate, &mut admission)?;
            if let Some(r) = self.check_replay(&req.envelope, digest)? {
                return Ok(r);
            }
            self.check_quota(&req.envelope.caller)?;
            let mut probe = Tx::new(&self.shared, ns, ctx.principal)?;
            let payloads =
                handlers::evidence::decision_payloads(&mut probe, &ctx, &req.envelope.body);
            (ns, payloads)
        };
        // DEV-09 (AEVC-REC-0007): a decision streams and re-hashes every chunk of its chunked
        // evidence payloads with no lock held, so this Namespace's writers and every query
        // proceed meanwhile; the decision then requires exactly this verification under the
        // writer lock. Nothing is cached: each decision verifies again.
        let verified = match req.envelope.body {
            Command::RefreshQualification { .. } | Command::PromoteChangePack { .. } => {
                let mut set = std::collections::BTreeSet::new();
                for (d, m) in &payloads {
                    handlers::evidence::verify_payload(self.shared.store.as_ref(), &ns, d, m)?;
                    set.insert(*d);
                }
                Some(set)
            }
            _ => None,
        };
        // Lock order: the Namespace's writer lock, then the runtime lock (`locks`).
        let _writer = self.ns_locks.lock(ns)?;
        let gate = self.gate(Some(ns))?;
        let (ns, ctx) = self.authenticate(&req, &gate, &mut admission)?;
        let env = &req.envelope;
        if let Some(r) = self.check_replay(env, digest)? {
            return Ok(r);
        }
        self.prune_requests()?;
        self.check_quota(&env.caller)?;
        let name = env.body.name();
        let had_payload = payload.is_some();
        let mut payload = payload;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let now = recovery::expire_leases(&self.shared, ns)?;
            let mut tx = Tx::new(&self.shared, ns, ctx.principal)?;
            tx.now = now;
            tx.request_id = Some(env.request_id);
            tx.actor = Some(ctx.principal);
            tx.unlock = Some(&gate);
            tx.verified_payloads = verified.clone();
            tx.protocol = env.protocol_version;
            let body = match (env.body.clone(), payload.take()) {
                (Command::PutImmutableObject { digest, .. }, Some(bytes)) => {
                    Command::PutImmutableObject { digest, bytes }
                }
                (body, _) => body,
            };
            let mut outcome = handlers::dispatch(&mut tx, &ctx, body);
            if tx.was_unlocked() {
                // The runtime lock was released while an extension process ran (D7, ADR 0026).
                // This Namespace's writer lock was held throughout, so its journal must not have
                // moved: the head is the fence covering every Namespace-scoped input (pack
                // generation, leases, registrations, policy). Runtime-wide request state is
                // rechecked because other Namespaces' commands ran meanwhile.
                if !tx.head_is_current()? {
                    let pending = std::mem::take(&mut tx.started_invocations);
                    let external = tx.ran_external();
                    drop(tx);
                    self.shared.metrics.fence_conflict();
                    let conflict = ProtocolError::new(
                        ErrorCode::Conflict,
                        "the Namespace changed while an extension call ran; its result was discarded",
                    );
                    if !pending.is_empty() {
                        // External-class runs are never re-run automatically (AEVC-EXT-0014).
                        let _ =
                            ext::mark_indeterminate(&self.shared, ns, &pending, "fencing conflict");
                        return Err(conflict);
                    }
                    // Only a command whose unlocked processes were all class `none` (confined,
                    // no external grant) is re-run; anything else may have had a side effect.
                    if attempt < 2 && !had_payload && !external {
                        continue;
                    }
                    return Err(conflict);
                }
                if let Err(e) = self.recheck_request(env) {
                    outcome = Err(e);
                }
            }
            return match outcome {
                Ok(result) => {
                    // Every started invocation: a staged completion is lost if this fails.
                    let pending = tx.started_invocations.clone();
                    let r = self.commit(tx, env, name, digest, result);
                    if r.is_err() && !pending.is_empty() {
                        // Best effort: if this cannot commit either, the invocation stays STARTED
                        // and startup recovery marks it INDETERMINATE. The command's error wins.
                        let _ = ext::mark_indeterminate(
                            &self.shared,
                            ns,
                            &pending,
                            "command did not commit",
                        );
                    }
                    r
                }
                Err(e) => {
                    let pending = std::mem::take(&mut tx.started_invocations);
                    drop(tx);
                    if !pending.is_empty() {
                        // Best effort, as above; startup recovery covers a failure here.
                        let _ =
                            ext::mark_indeterminate(&self.shared, ns, &pending, e.code.as_str());
                    }
                    self.audited(&gate, ns, &ctx, name, Err(e))
                }
            };
        }
    }

    /// Runtime-wide request state that another Namespace's command may have changed while the
    /// runtime lock was released: the request ID and nonce stay unused and the caller's quota
    /// holds. Freshness is not re-evaluated; it is judged when the command starts.
    fn recheck_request(&self, env: &CommandEnvelope) -> Result<()> {
        let store = &self.shared.store;
        if store.get_request(&env.caller, &env.request_id)?.is_some()
            || store.nonce_used(&env.caller, &env.nonce)?
        {
            return Err(ProtocolError::new(
                ErrorCode::ReplayDetected,
                "the request ID or nonce was used by a concurrent request",
            ));
        }
        self.check_quota(&env.caller)
    }

    fn execute_admin(&self, req: SignedRequest<Command>, digest: Digest) -> Result<CommandReceipt> {
        let env = &req.envelope;
        let admin = self
            .shared
            .config
            .admins
            .iter()
            .find(|a| a.id == env.caller)
            .ok_or_else(|| {
                err::unauthorized("only runtime administrators may create namespaces")
            })?;
        req.verify(&admin.public_key)?;
        if env.act_as.is_some() {
            return Err(err::invalid("CreateNamespace cannot use act_as"));
        }
        if let Some(r) = self.check_replay(env, digest)? {
            return Ok(r);
        }
        self.check_quota(&env.caller)?;
        let ns: NamespaceId = self.shared.ids.next();
        let mut tx = Tx::new(&self.shared, ns, admin.id)?;
        tx.request_id = Some(env.request_id);
        tx.actor = Some(admin.id);
        let ctx = Ctx {
            principal: admin.id,
            caller: admin.id,
            roots: vec![],
            request_id: env.request_id,
        };
        let result = handlers::dispatch(&mut tx, &ctx, env.body.clone())?;
        self.commit(tx, env, "CreateNamespace", digest, result)
    }

    fn commit(
        &self,
        mut tx: Tx<'_>,
        env: &CommandEnvelope,
        name: &str,
        digest: Digest,
        result: CommandResult,
    ) -> Result<CommandReceipt> {
        if tx.event_count() == 0 {
            return Err(err::internal(format!("{name} produced no audit event")));
        }
        let (first_seq, last_seq) = (tx.first_seq, tx.last_seq());
        let receipt = Receipt {
            request_id: env.request_id,
            command: name.to_owned(),
            caller: env.caller,
            envelope_digest: digest,
            result: result.clone(),
            first_seq,
            last_seq,
            runtime_instance: self.shared.instance,
            completed_at: tx.now,
        };
        let receipt_obj = tx.object(
            ObjectKind::Receipt,
            Some(env.request_id.to_string()),
            &receipt,
            true,
        )?;
        let events = tx.finish_events()?;
        let mut batch = tx.into_batch(events)?;
        batch.requests.push(RequestRecord {
            principal: env.caller,
            request_id: env.request_id,
            nonce: env.nonce.clone(),
            envelope_digest: digest,
            receipt: Some(receipt_obj.digest()),
            issued_at: env.issued_at,
        });
        self.shared.store.commit(batch)?;
        self.count_request(&env.caller);
        self.shared.notify.send_modify(|v| *v += 1);
        Ok(CommandReceipt {
            receipt: receipt_obj.digest(),
            request_id: env.request_id,
            result,
            first_seq,
            last_seq,
        })
    }

    fn record_denial(
        &self,
        ns: NamespaceId,
        ctx: &Ctx,
        command: &str,
        e: &ProtocolError,
    ) -> Result<()> {
        self.shared.metrics.denial();
        let mut tx = Tx::new(&self.shared, ns, ctx.principal)?;
        tx.request_id = Some(ctx.request_id);
        tx.actor = Some(ctx.principal);
        if e.code == ErrorCode::SandboxUnavailable {
            // MA-37: the runner policy refused to start an extension; nothing was spawned.
            tx.emit(
                "extension.runner_refused",
                serde_json::json!({"command": command, "code": e.code, "reason": e.message, "caller": ctx.caller}),
                vec![ctx.principal.to_string()],
            );
        } else {
            tx.emit(
                "authorization.denied",
                serde_json::json!({"command": command, "action": e.missing_action, "code": e.code, "caller": ctx.caller}),
                vec![ctx.principal.to_string()],
            );
        }
        let events = tx.finish_events()?;
        let batch = tx.into_batch(events)?;
        self.shared.store.commit(batch)?;
        self.shared.notify.send_modify(|v| *v += 1);
        Ok(())
    }

    /// Executes a signed query envelope. Queries never mutate state.
    pub fn query(&self, env: QueryEnvelope) -> Result<Value> {
        self.query_signed(SignedRequest::from_envelope(env)?)
    }

    /// Executes a signed query envelope received as a JSON-model value (transports).
    pub fn query_value(&self, v: Value) -> Result<Value> {
        self.query_signed(SignedRequest::from_value(v)?)
    }

    fn query_signed(&self, req: SignedRequest<Query>) -> Result<Value> {
        let gate = self.gate(None)?;
        self.shared.metrics.query();
        Self::check_version(&req.envelope, crate::protocol::compat::query_feature_0_2)?;
        let mut admission = None;
        let (ns, ctx) = self.authenticate(&req, &gate, &mut admission)?;
        self.check_fresh(&req.envelope)?;
        let tx = Tx::new(&self.shared, ns, ctx.principal)?;
        let version = req.envelope.protocol_version;
        // Results are canonical-encodable: absent fields are omitted, never null.
        let r = queries::dispatch(&tx, &ctx, req.envelope.body)
            .map(tx::strip)
            .and_then(|v| Self::representable(version, v))
            .and_then(|v| self.within_response_budget(v));
        drop(tx);
        self.audited(&gate, ns, &ctx, "query", r)
    }

    /// AEVC-QRY-0009: an answer larger than the budget is refused whole, never truncated.
    fn within_response_budget(&self, v: Value) -> Result<Value> {
        let limit = self.shared.config.max_query_response_bytes;
        let size = serde_json::to_vec(&v)
            .map_err(|e| err::internal(format!("encode: {e}")))?
            .len();
        if size > limit {
            let mut e = ProtocolError::new(
                ErrorCode::ResourceLimit,
                format!("the answer is {size} bytes, more than the {limit}-byte query response budget; narrow it (limit, after, max_depth) or use its paged form"),
            );
            e.retryable = false;
            return Err(e);
        }
        Ok(v)
    }

    /// Records an authorization denial of an authenticated request (AEVC-AUTH-0007) and passes
    /// the result through.
    fn audited<T>(
        &self,
        gate: &locks::Gate<'_>,
        ns: NamespaceId,
        ctx: &Ctx,
        what: &str,
        r: Result<T>,
    ) -> Result<T> {
        if let Err(e) = &r {
            let refused = is_authority_error(e.code) || e.code == ErrorCode::SandboxUnavailable;
            if refused && self.shared.config.audit_denials {
                // The denial is a journal write: it needs the Namespace's writer lock. It is
                // durable before the authority error is returned; if it cannot be written,
                // that error is returned instead (AEVC-AUTH-0007).
                gate.with_namespace(ns, || self.record_denial(ns, ctx, what, e))?;
            }
        }
        r
    }

    /// Opens a long-lived event subscription. The envelope must be a signed `ListEvents` query;
    /// it is authenticated once, and `namespace.read` is re-authorized on every poll so
    /// revocation ends the subscription.
    pub fn subscribe(&self, env: QueryEnvelope, subjects: Vec<String>) -> Result<Subscription> {
        self.subscribe_value(crate::canonical::to_value(&env)?, subjects)
    }

    /// [`Runtime::subscribe`] for an envelope received as a value.
    pub fn subscribe_value(&self, v: Value, subjects: Vec<String>) -> Result<Subscription> {
        let req = SignedRequest::<Query>::from_value(v)?;
        let gate = self.gate(None)?;
        Self::check_version(&req.envelope, crate::protocol::compat::query_feature_0_2)?;
        let Query::ListEvents { after, kinds, .. } = req.envelope.body.clone() else {
            return Err(err::invalid(
                "subscriptions are opened with a ListEvents query envelope",
            ));
        };
        let mut admission = None;
        let (ns, ctx) = self.authenticate(&req, &gate, &mut admission)?;
        self.check_fresh(&req.envelope)?;
        let tx = Tx::new(&self.shared, ns, ctx.principal)?;
        let r = authz(&tx, &ctx, "namespace.read", None);
        let head = tx.head_seq();
        drop(tx);
        self.audited(&gate, ns, &ctx, "subscribe", r)?;
        // AEVC-EVT-0007: a 0.2 subscriber resuming past the head is told so, never left waiting
        // on a journal that is not the one its cursor came from.
        if req.envelope.protocol_version != crate::protocol::PROTOCOL_0_1 && after > head {
            return Err(err::invalid(format!(
                "cursor {after} is ahead of the journal head {head}: the journal this cursor came from is not the one served here"
            )));
        }
        Ok(Subscription {
            filter: EventFilter {
                namespace: ns,
                after,
                kinds,
                subjects,
            },
            ctx,
        })
    }

    /// Returns up to `limit` new matching events and advances the subscription cursor.
    pub fn poll(&self, sub: &mut Subscription, limit: usize) -> Result<Vec<Event>> {
        let gate = self.gate(None)?;
        let ns = sub.filter.namespace;
        let tx = Tx::new(&self.shared, ns, sub.ctx.principal)?;
        let r = authz(&tx, &sub.ctx, "namespace.read", None);
        drop(tx);
        self.audited(&gate, ns, &sub.ctx, "subscribe", r)?;
        let mut out = Vec::new();
        loop {
            let page = self
                .shared
                .store
                .read_events(&ns, sub.filter.after, limit.max(1))?;
            let Some(last) = page.last().map(|e| e.sequence) else {
                break;
            };
            for e in page {
                if out.len() == limit {
                    return Ok(out);
                }
                let seq = e.sequence;
                if sub.filter.matches(&e) {
                    out.push(e);
                }
                sub.filter.after = seq;
            }
            if sub.filter.after < last {
                break;
            }
        }
        Ok(out)
    }

    /// Recovery/maintenance tick: expires execution leases in every Namespace. The daemon calls
    /// this periodically; commands also expire leases of their Namespace lazily.
    pub fn tick(&self) -> Result<()> {
        {
            let _g = self.guard()?;
            self.prune_requests()?;
        }
        for ns in self.shared.store.namespaces()? {
            // Never wait for a writer lock: a busy Namespace's commands expire its leases
            // themselves, and the next tick retries.
            let Some(_writer) = self.ns_locks.try_lock(ns)? else {
                continue;
            };
            let _g = self.guard()?;
            recovery::expire_leases(&self.shared, ns)?;
            handlers::staging::sweep(&self.shared, ns)?;
        }
        self.shared.notify.send_modify(|v| *v += 1);
        Ok(())
    }

    /// Loads a Namespace-visible object after authorizing `object.read` for the envelope's
    /// caller (used by transport object endpoints).
    pub fn read_object(&self, env: QueryEnvelope, digest: &Digest) -> Result<ImmutableObject> {
        self.read_object_value(crate::canonical::to_value(&env)?, digest)
    }

    /// [`Runtime::read_object`] for an envelope received as a value.
    pub fn read_object_value(&self, v: Value, digest: &Digest) -> Result<ImmutableObject> {
        let req = SignedRequest::<Query>::from_value(v)?;
        let gate = self.gate(None)?;
        Self::check_version(&req.envelope, crate::protocol::compat::query_feature_0_2)?;
        let mut admission = None;
        let (ns, ctx) = self.authenticate(&req, &gate, &mut admission)?;
        self.check_fresh(&req.envelope)?;
        let tx = Tx::new(&self.shared, ns, ctx.principal)?;
        let r =
            authz(&tx, &ctx, "object.read", None).and_then(|_| check_protected(&tx, &ctx, digest));
        self.audited(&gate, ns, &ctx, "GetObject", r)?;
        let o = tx.load_object(digest)?.ok_or_else(|| {
            err::not_found(format!("object {digest} not found")).with_object(digest)
        })?;
        let version = req.envelope.protocol_version;
        if o.envelope().protocol_version > version {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolVersionUnsupported,
                format!(
                    "object {digest} is a protocol {} object and cannot be represented under protocol {version}",
                    o.envelope().protocol_version
                ),
            ));
        }
        Ok(o)
    }
}

/// Unix milliseconds embedded in a UUIDv7 request ID (AEVC-ID-0002).
pub(crate) fn request_id_millis(id: &RequestId) -> u64 {
    id.as_bytes()[..6]
        .iter()
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

fn view_principal(view: &NsView<'_, '_>, id: PrincipalId) -> Result<Principal> {
    use crate::authority::AuthorityView;
    let p = view
        .principal(&id)?
        .ok_or_else(|| err::unauthorized(format!("unknown principal {id}")))?;
    if p.kind == PrincipalKind::Actor {
        return Err(err::unauthorized("actors cannot authenticate directly"));
    }
    Ok(p)
}

/// Authorizes the request's effective principal for `action` (default deny).
pub(crate) fn authz(
    tx: &Tx<'_>,
    ctx: &Ctx,
    action: &str,
    resource: Option<&ResourceRef>,
) -> Result<Authorization> {
    let view = NsView {
        tx,
        roots: ctx.roots.clone(),
    };
    authorize(
        &view,
        tx.now,
        &Request {
            principal: ctx.principal,
            action,
            resource,
            pack: None,
        },
    )
}

/// Objects bound to resource content (contract-0.2 transcripts and the blobs they reference) are
/// readable only with `resource.read` authority over every bound resource (AEVC-EXT-0013).
/// Possession of a digest is never permission to read the bytes.
pub(crate) fn check_protected(tx: &Tx<'_>, ctx: &Ctx, digest: &Digest) -> Result<()> {
    let bound: Option<Vec<ResourceRef>> =
        tx.peek(records::PROTECTED_OBJECT, &records::key(&tx.ns, digest))?;
    for r in bound.unwrap_or_default() {
        authz(tx, ctx, "resource.read", Some(&r))?;
    }
    Ok(())
}

/// Authorizes a pack-addressed action: grants constrained by `aevc.packs` must name `pack`
/// (AEVC-CAP-0009).
pub(crate) fn authz_pack(
    tx: &Tx<'_>,
    ctx: &Ctx,
    action: &str,
    pack: crate::protocol::PackId,
) -> Result<Authorization> {
    let view = NsView {
        tx,
        roots: ctx.roots.clone(),
    };
    authorize(
        &view,
        tx.now,
        &Request {
            principal: ctx.principal,
            action,
            resource: None,
            pack: Some(pack),
        },
    )
}
