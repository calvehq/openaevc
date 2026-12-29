//! Command handlers. Each handler authorizes, validates, stages state changes and emits at
//! least one journal event through the transaction; the caller commits atomically.

pub(crate) mod baseline;
pub(crate) mod evidence;
mod exchange;
mod execution;
pub(crate) mod extensions;
mod graph;
mod namespace;
pub(crate) mod packs;
mod promotion;
pub(crate) mod staging;
pub(crate) use execution::expire_leases;
pub(crate) use graph::{all_packs, edges, owner, wait_edges, work_status};

use crate::protocol::{Command, CommandResult};

use crate::runtime::tx::Tx;
use crate::runtime::{Ctx, Result};

pub(crate) fn dispatch(tx: &mut Tx<'_>, ctx: &Ctx, cmd: Command) -> Result<CommandResult> {
    use Command::*;
    match cmd {
        CreateNamespace {
            root_principals,
            metadata,
        } => namespace::create(tx, ctx, root_principals, metadata),
        RegisterPrincipal { principal } => namespace::register_principal(tx, ctx, principal),
        IssueCapabilityGrant { grant } => namespace::issue_grant(tx, ctx, grant),
        RevokeCapabilityGrant { grant, reason } => namespace::revoke_grant(tx, ctx, grant, reason),
        RegisterPolicy {
            document,
            mandatory,
        } => namespace::register_policy(tx, ctx, document, mandatory),
        CreateChangePack { spec } => packs::create(tx, ctx, spec),
        CreateRevisionPack {
            relation,
            targets,
            spec,
        } => packs::create_revision(tx, ctx, relation, targets, spec),
        UpdateChangePack {
            pack,
            expected_generation,
            intent,
            resource_refs,
            required_policies,
            extension_bindings,
            conflicts_with,
            metadata,
        } => packs::update(
            tx,
            ctx,
            pack,
            expected_generation,
            intent,
            resource_refs,
            required_policies,
            extension_bindings,
            conflicts_with,
            metadata,
        ),
        AddWorkUnit {
            pack,
            expected_generation,
            kind,
            spec,
            depends_on,
        } => graph::add_work_unit(tx, ctx, pack, expected_generation, kind, spec, depends_on),
        UpdateWorkUnit {
            pack,
            expected_generation,
            work_unit,
            spec,
            state,
        } => graph::update_work_unit(tx, ctx, pack, expected_generation, work_unit, spec, state),
        AddActiveDependency {
            pack,
            expected_generation,
            from,
            to,
            kind,
            annotations,
        } => graph::add_dependency(
            tx,
            ctx,
            pack,
            expected_generation,
            from,
            to,
            kind,
            annotations,
        ),
        RemoveActiveDependency {
            pack,
            expected_generation,
            from,
            to,
            kind,
        } => graph::remove_dependency(tx, ctx, pack, expected_generation, from, to, kind),
        SealChangePack {
            pack,
            expected_generation,
        } => packs::seal(tx, ctx, pack, expected_generation),
        ReopenChangePack {
            pack,
            expected_generation,
            baseline_context,
        } => packs::reopen(tx, ctx, pack, expected_generation, baseline_context),
        AbandonChangePack {
            pack,
            expected_generation,
        } => packs::abandon(tx, ctx, pack, expected_generation),
        QuarantineChangePack { pack, reason } => packs::quarantine(tx, ctx, pack, reason),
        ReleaseQuarantine { pack } => packs::release(tx, ctx, pack),
        PromoteChangePack { pack, generation } => promotion::promote(tx, ctx, pack, generation),
        RegisterExtension {
            entrypoint,
            artifact_digest,
            approved_host_capabilities,
            legacy_external_apply,
            approve_unconfined,
        } => extensions::register(
            tx,
            ctx,
            entrypoint,
            artifact_digest,
            approved_host_capabilities,
            legacy_external_apply,
            approve_unconfined,
        ),
        UnregisterExtension { extension } => extensions::unregister(tx, ctx, extension),
        RegisterProvider { provider } => extensions::register_provider(tx, ctx, provider),
        StartExecution { request } => execution::start(tx, ctx, request),
        HeartbeatExecution {
            execution: e,
            lease,
            generation,
        } => execution::heartbeat(tx, ctx, e, lease, generation),
        CancelExecution {
            execution: e,
            reason,
        } => execution::cancel(tx, ctx, e, reason),
        SubmitEffectProposal {
            execution: e,
            lease,
            effect,
            idempotency_key,
        } => execution::submit_effect(tx, ctx, e, lease, effect, idempotency_key),
        AppendObservation {
            execution: e,
            lease,
            kind,
            payload,
            blob,
            related_resources,
            related_effects,
            blob_ref,
        } => execution::append_observation(
            tx,
            ctx,
            e,
            lease,
            kind,
            payload,
            blob,
            related_resources,
            related_effects,
            blob_ref,
        ),
        CompleteExecution {
            execution: e,
            lease,
        } => execution::complete(tx, ctx, e, lease),
        FailExecution {
            execution: e,
            lease,
            reason,
        } => execution::fail(tx, ctx, e, lease, reason),
        RegisterEvidence {
            pack,
            generation,
            candidate,
            kind,
            payload,
            schema,
            sources,
            extension,
            payload_ref,
        } => evidence::register_evidence(
            tx,
            ctx,
            evidence::Registration {
                pack,
                generation,
                candidate,
                kind,
                payload,
                payload_ref,
                schema,
                sources,
                extension,
            },
        ),
        RunVerification {
            pack,
            generation,
            verifier,
            config,
            evidence: e,
            rerun_of,
        } => evidence::run_verification(tx, ctx, pack, generation, verifier, config, e, rerun_of),
        RunEvaluation {
            pack,
            generation,
            evaluator,
            config,
            inputs,
        } => evidence::run_evaluation(tx, ctx, pack, generation, evaluator, config, inputs),
        RefreshQualification { pack, generation } => {
            evidence::refresh_qualification(tx, ctx, pack, generation)
        }
        CreateBaseline {
            members,
            edges: e,
            policies,
            metadata,
        } => baseline::create(tx, ctx, members, e, policies, metadata),
        PutImmutableObject { digest, bytes } => exchange::put(tx, ctx, digest, bytes),
        PutImmutableObjects { objects } => exchange::put_batch(tx, ctx, objects),
        BeginUpload { manifest } => staging::begin(tx, ctx, manifest),
        PutStagedChunk {
            manifest,
            index,
            bytes,
        } => staging::put_chunk(tx, ctx, manifest, index, bytes),
        FinalizeUpload { manifest } => staging::finalize(tx, ctx, manifest),
        AbortUpload { manifest } => staging::abort(tx, ctx, manifest),
    }
}
