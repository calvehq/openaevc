//! Case registry. Each case lists the requirement IDs it verifies.

mod adapters;
mod authority;
mod core;
mod decisions;
mod extension;
mod full;
mod runtime;
mod scenarios;
mod scenarios_domain;
mod scenarios_index;
mod scenarios_large;
mod scenarios_partial;
mod scenarios_restart;

use crate::{Case, CaseFuture, Ctx, Profile};

macro_rules! registry {
    ($( $id:literal, $profile:ident, [$($req:literal),* $(,)?], $f:path; )*) => {
        /// All registered cases, in execution order.
        pub fn all() -> Vec<Case> {
            vec![$({
                fn run<'a>(cx: &'a Ctx) -> CaseFuture<'a> {
                    Box::pin($f(cx))
                }
                Case { id: $id, profile: Profile::$profile, requirements: &[$($req),*], run }
            }),*]
        }
    };
}

registry! {
    "core.objects.round_trip", Core, ["AEVC-OBJ-0001", "AEVC-ID-0003", "AEVC-ID-0004", "AEVC-ENC-0004", "AEVC-XCH-0004", "AEVC-XCH-0006"], core::objects_round_trip;
    "core.objects.invalid_rejected", Core, ["AEVC-OBJ-0002", "AEVC-OBJ-0003", "AEVC-OBJ-0006", "AEVC-ENC-0005", "AEVC-ENC-0007", "AEVC-XCH-0002", "AEVC-VER-0004", "AEVC-ID-0008"], core::objects_invalid_rejected;
    "core.objects.signature_identity", Core, ["AEVC-OBJ-0001", "AEVC-OBJ-0002", "AEVC-OBJ-0006"], core::signature_identity;
    "core.envelope.data_model", Core, ["AEVC-ENC-0001", "AEVC-ENC-0002", "AEVC-ENC-0003"], core::envelope_data_model;
    "core.envelope.key_order", Core, ["AEVC-ENC-0008"], core::key_order;
    "core.text.byte_exact", Core, ["AEVC-ENC-0006"], core::text_byte_exact;
    "core.identifiers", Core, ["AEVC-ID-0001", "AEVC-ID-0002"], core::identifiers;
    "core.signatures", Core, ["AEVC-ID-0005", "AEVC-ID-0006"], core::signatures;
    "core.errors", Core, ["AEVC-ERR-0001", "AEVC-ERR-0002", "AEVC-ERR-0003"], core::errors;
    "core.versioning", Core, ["AEVC-VER-0001", "AEVC-VER-0002", "AEVC-VER-0003"], core::versioning;
    "core.version_0_1_requests", Core, ["AEVC-VER-0006", "AEVC-VER-0007"], core::version_0_1_requests;
    "core.version_stamp", Core, ["AEVC-VER-0004", "AEVC-VER-0005"], core::version_stamp;
    "core.ordering_and_timestamps", Core, ["AEVC-ID-0007"], core::ordering;

    "authority.unauthenticated", Authority, ["AEVC-AUTH-0001"], authority::unauthenticated;
    "authority.act_as", Authority, ["AEVC-AUTH-0002"], authority::act_as;
    "authority.default_deny", Authority, ["AEVC-AUTH-0003"], authority::default_deny;
    "authority.every_entry_point", Authority, ["AEVC-AUTH-0004", "AEVC-TRN-0001"], authority::every_entry_point;
    "authority.replay", Authority, ["AEVC-AUTH-0005"], authority::replay;
    "policy.no_clock", Authority, ["AEVC-POL-0010"], authority::no_clock;
    "authority.unknown_constraint_rejected", Authority, ["AEVC-CAP-0006"], authority::unknown_constraint_rejected;
    "authority.idempotency", Authority, ["AEVC-AUTH-0006"], authority::idempotency;
    "authority.receipts", Authority, ["AEVC-AUTH-0009"], authority::receipts;
    "authority.retention_horizon", Authority, ["AEVC-AUTH-0006", "AEVC-AUTH-0008"], authority::retention_horizon;
    "authority.denial_audit", Authority, ["AEVC-AUTH-0007"], authority::denial_audit;
    "capability.validity", Authority, ["AEVC-CAP-0001"], authority::grant_validity;
    "capability.rooted", Authority, ["AEVC-CAP-0002"], authority::rooted;
    "capability.delegation", Authority, ["AEVC-CAP-0003"], authority::delegation;
    "capability.issuer_submits", Authority, ["AEVC-CAP-0004"], authority::issuer_submits;
    "capability.revocation", Authority, ["AEVC-CAP-0005"], authority::revocation;
    "capability.constraints", Authority, ["AEVC-CAP-0006"], authority::constraints;
    "capability.resource_scoped", Authority, ["AEVC-CAP-0007"], authority::resource_scoped;
    "capability.pack_scope", Authority, ["AEVC-CAP-0009"], authority::pack_scope;
    "capability.failure_precedence", Authority, ["AEVC-CAP-0010", "AEVC-ERR-0003"], decisions::failure_precedence;
    "capability.delegation_codes", Authority, ["AEVC-CAP-0012", "AEVC-CAP-0005"], decisions::delegation_codes;
    "namespace.isolation", Authority, ["AEVC-NS-0001", "AEVC-NS-0002", "AEVC-NS-0003", "AEVC-NS-0004"], authority::namespaces;

    "lifecycle.generations", Runtime, ["AEVC-LIFE-0001"], runtime::generations;
    "lifecycle.sealing", Runtime, ["AEVC-LIFE-0002", "AEVC-LIFE-0003"], runtime::sealing;
    "lifecycle.reopen_invalidates", Runtime, ["AEVC-LIFE-0004", "AEVC-EVD-0002", "AEVC-VRF-0003"], runtime::reopen_invalidates;
    "lifecycle.terminal", Runtime, ["AEVC-LIFE-0005", "AEVC-PRO-0003"], runtime::terminal;
    "lifecycle.quarantine", Runtime, ["AEVC-LIFE-0006"], runtime::quarantine;
    "lifecycle.carry_forward", Runtime, ["AEVC-LIFE-0008", "AEVC-LIFE-0009", "AEVC-LIFE-0011", "AEVC-PRO-0001"], runtime::carry_forward;
    "lifecycle.list_change_packs", Runtime, ["AEVC-LIFE-0012"], runtime::list_change_packs;
    "lifecycle.quarantine_fence", Runtime, ["AEVC-LIFE-0006"], decisions::quarantine_fence;
    "lifecycle.quarantined_abandon", Runtime, ["AEVC-LIFE-0006", "AEVC-LIFE-0005"], decisions::quarantined_abandon;
    "lifecycle.abandon_fence", Runtime, ["AEVC-LIFE-0006", "AEVC-EXE-0004"], decisions::abandon_fence;
    "capability.recorded_chain", Runtime, ["AEVC-CAP-0011", "AEVC-LIFE-0008"], decisions::recorded_chain;
    "graph.duplicate_edge", Runtime, ["AEVC-ACG-0004"], decisions::duplicate_edge;
    "execution.admission_precedence", Runtime, ["AEVC-EXE-0001", "AEVC-EXE-0002"], decisions::admission_precedence;
    "execution.worker_precedence", Runtime, ["AEVC-EXE-0004", "AEVC-EXE-0006"], decisions::worker_precedence;
    "query.operation_status", Runtime, ["AEVC-QRY-0007"], runtime::operation_status;
    "query.bounded_journal", Runtime, ["AEVC-QRY-0008", "AEVC-QRY-0009", "AEVC-EVT-0007"], runtime::bounded_journal;
    "query.evidence_references", Runtime, ["AEVC-QRY-0010"], runtime::evidence_references;
    "query.inspection", Runtime, ["AEVC-QRY-0001", "AEVC-QRY-0002", "AEVC-QRY-0003", "AEVC-QRY-0004", "AEVC-QRY-0005", "AEVC-QRY-0006"], runtime::inspection;
    "lifecycle.promotion_requires_qualification", Runtime, ["AEVC-LIFE-0007"], runtime::requires_qualification;
    "graph.dependencies", Runtime, ["AEVC-ACG-0001", "AEVC-ACG-0002", "AEVC-ACG-0003"], runtime::graph;
    "execution.admission", Runtime, ["AEVC-EXE-0001", "AEVC-EXE-0003"], runtime::admission;
    "execution.scope_authority", Runtime, ["AEVC-EXE-0002", "AEVC-EXE-0007"], runtime::scope_authority;
    "execution.worker_rules", Runtime, ["AEVC-EXE-0004"], runtime::worker_rules;
    "execution.provider_ownership", Runtime, ["AEVC-EXE-0009"], runtime::provider_ownership;
    "execution.lost", Runtime, ["AEVC-EXE-0005", "AEVC-EXE-0006"], runtime::lost;
    "execution.effect_idempotency", Runtime, ["AEVC-EXE-0010", "AEVC-EXE-0003"], runtime::effect_idempotency;
    "execution.attempt_history", Runtime, ["AEVC-EXE-0011"], runtime::attempt_history;
    "execution.generation_fence", Runtime, ["AEVC-EXE-0008"], runtime::generation_fence;
    "execution.effects_and_provenance", Runtime, ["AEVC-EXE-0008", "AEVC-OBS-0001", "AEVC-OBS-0002"], runtime::effects;
    "lifecycle.foreign_effect_rejected", Runtime, ["AEVC-OBS-0001", "AEVC-EXE-0004"], runtime::foreign_effect;
    "evidence.binding", Runtime, ["AEVC-EVD-0001"], runtime::evidence;
    "evidence.origin", Runtime, ["AEVC-EVD-0003", "AEVC-EVD-0004"], runtime::evidence_origin;
    "compat.version_security_fields", Runtime, ["AEVC-VER-0005", "AEVC-VER-0007", "AEVC-EVD-0003"], runtime::version_security_fields;
    "verification.results", Runtime, ["AEVC-VRF-0001", "AEVC-VRF-0002", "AEVC-VRF-0004", "AEVC-VRF-0005"], runtime::verification;
    "evaluation.results", Runtime, ["AEVC-EVL-0001", "AEVC-EVL-0002"], runtime::evaluation;
    "verification.read_scope", Runtime, ["AEVC-VRF-0008", "AEVC-EXT-0005"], runtime::read_scope;
    "policy.gates", Runtime, ["AEVC-POL-0001", "AEVC-POL-0002", "AEVC-POL-0003", "AEVC-POL-0004", "AEVC-POL-0005", "AEVC-POL-0006"], runtime::policy;
    "promotion.transaction", Runtime, ["AEVC-PRO-0001", "AEVC-PRO-0002", "AEVC-PRO-0004"], runtime::promotion;
    "promotion.stale_baseline_context", Runtime, ["AEVC-VRF-0007", "AEVC-PRO-0001"], runtime::stale_baseline_context;
    "revision.history", Runtime, ["AEVC-REV-0001", "AEVC-REV-0002", "AEVC-REV-0003"], runtime::revisions;
    "baseline.immutability", Runtime, ["AEVC-BSL-0001", "AEVC-BSL-0002", "AEVC-BSL-0003"], runtime::baselines;
    "composition.rules", Runtime, ["AEVC-CMP-0001", "AEVC-CMP-0002", "AEVC-CMP-0003", "AEVC-CMP-0004", "AEVC-CMP-0005"], runtime::composition;
    "events.journal", Runtime, ["AEVC-EVT-0001", "AEVC-EVT-0002", "AEVC-EVT-0003", "AEVC-EVT-0004", "AEVC-EVT-0005"], runtime::events;
    "transport.semantics", Runtime, ["AEVC-TRN-0002", "AEVC-TRN-0003", "AEVC-TRN-0004", "AEVC-TRN-0005"], runtime::transport;

    "extension.confinement", ExtensionHost, ["AEVC-EXT-0001"], extension::confinement;
    "extension.pinning", ExtensionHost, ["AEVC-EXT-0002"], extension::pinning;
    "extension.kinds", ExtensionHost, ["AEVC-EXT-0004", "AEVC-EXT-0010"], extension::kinds;
    "extension.kind_conflicts", ExtensionHost, ["AEVC-EXT-0003"], extension::kind_conflicts;
    "extension.upgrades", ExtensionHost, ["AEVC-EXT-0010"], extension::upgrades;
    "extension.unsupported_capabilities", ExtensionHost, ["AEVC-EXT-0004", "AEVC-EXT-0009"], extension::unsupported_capabilities;
    "extension.capabilities", ExtensionHost, ["AEVC-EXT-0005"], extension::capabilities;
    "extension.limits", ExtensionHost, ["AEVC-EXT-0006"], extension::limits;
    "extension.environment", ExtensionHost, ["AEVC-EXT-0007", "AEVC-EXT-0021"], extension::environment;
    "extension.reverification", ExtensionHost, ["AEVC-EXT-0008", "AEVC-EXT-0021"], extension::reverification;
    "extension.apply_capabilities", ExtensionHost, ["AEVC-EXT-0005"], extension::apply_capabilities;
    "extension.transcripts", ExtensionHost, ["AEVC-EXT-0013"], extension::transcripts;
    "extension.indeterminate_invocations", ExtensionHost, ["AEVC-EXT-0014"], extension::indeterminate_invocations;
    "extension.partial_output", ExtensionHost, ["AEVC-EXT-0006", "AEVC-EXT-0014", "AEVC-EXT-0020"], extension::partial_output;
    "extension.runner_policy", ExtensionHost, ["AEVC-EXT-0015"], extension::runner_policy;
    "extension.wasm_runner", ExtensionHost, ["AEVC-EXT-0016"], extension::wasm_runner;
    "extension.operation_descriptors", ExtensionHost, ["AEVC-EXT-0017"], extension::operation_descriptors;
    "extension.streaming", ExtensionHost, ["AEVC-EXT-0018"], extension::streaming;
    "adapter.consumer_workflow", ExtensionHost, ["AEVC-ADP-0002", "AEVC-ADP-0003", "AEVC-ADP-0005"], adapters::consumer_workflow;
    "adapter.host_contract", ExtensionHost, ["AEVC-ADP-0001", "AEVC-ADP-0004", "AEVC-ADP-0006", "AEVC-ADP-0007"], adapters::host_contract;
    "concurrency.query_during_extension_call", ExtensionHost, ["AEVC-EVT-0006"], extension::query_during_extension_call;
    "policy.fact_namespaces", ExtensionHost, ["AEVC-POL-0009"], extension::fact_namespaces;
    "lifecycle.remediation", ExtensionHost, ["AEVC-LIFE-0010"], extension::remediation;
    "composition.unknown_conflict_blocks", ExtensionHost, ["AEVC-CMP-0006"], extension::unknown_conflict_blocks;
    "verification.reregistered_manifest", ExtensionHost, ["AEVC-VRF-0006"], extension::reregistered_manifest;
    "promotion.stale_evidence_reverified", ExtensionHost, ["AEVC-POL-0010"], extension::stale_evidence_reverified;
    "extension.reserved_names", ExtensionHost, ["AEVC-EXT-0012"], extension::reserved_names;
    "policy.reserved_facts", ExtensionHost, ["AEVC-POL-0007", "AEVC-POL-0008"], extension::reserved_facts;
    "policy.fact_collision", ExtensionHost, ["AEVC-POL-0008"], extension::fact_collision;
    "policy.reserved_prefix_owner", ExtensionHost, ["AEVC-POL-0007"], extension::reserved_prefix_owner;

    "full.recovery", Full, ["AEVC-REC-0001", "AEVC-REC-0002", "AEVC-REC-0003", "AEVC-REC-0004"], full::recovery;
    "full.exchange", Full, ["AEVC-XCH-0001", "AEVC-OBJ-0004", "AEVC-OBJ-0005", "AEVC-BSL-0003"], full::exchange;
    "full.state_integrity", Full, ["AEVC-REC-0005"], full::state_integrity;
    "full.genesis_migration", Full, ["AEVC-REC-0006"], full::genesis_migration;
    "full.reserved_prefix_retirement", Full, ["AEVC-EXT-0019"], full::reserved_prefix_retirement;
    "full.fail_closed_authority", Full, ["AEVC-CAP-0008"], full::fail_closed_authority;
    "full.inert_imports", Full, ["AEVC-XCH-0003", "AEVC-BSL-0002"], full::inert_imports;
    "full.blob_manifest", Full, ["AEVC-XCH-0005", "AEVC-XCH-0006"], full::blob_manifest;
    "full.paged_exchange", Full, ["AEVC-XCH-0008"], full::paged_exchange;
    "full.staged_upload", Full, ["AEVC-XCH-0007"], full::staged_upload;
    "full.manifest_payloads", Full, ["AEVC-XCH-0009"], full::manifest_payloads;
    "full.chunked_evidence_integrity", Full, ["AEVC-REC-0007"], full::chunked_evidence_integrity;

    "scenario.a", Full, ["AEVC-CAP-0009", "AEVC-EXE-0010", "AEVC-LIFE-0007", "AEVC-PRO-0001", "AEVC-AUTH-0007", "AEVC-OBS-0001"], scenarios::scenario_a;
    "scenario.b", Full, ["AEVC-LIFE-0004", "AEVC-LIFE-0008", "AEVC-LIFE-0011", "AEVC-VRF-0003", "AEVC-EXE-0008"], scenarios::scenario_b;
    "scenario.c", Full, ["AEVC-BSL-0001", "AEVC-EVT-0001", "AEVC-EVT-0002"], scenarios::scenario_c;
    "scenario.d", Full, ["AEVC-CMP-0003", "AEVC-LIFE-0001"], scenarios::scenario_d;
    "scenario.e", Full, ["AEVC-EXE-0005", "AEVC-EXE-0006", "AEVC-LIFE-0009"], scenarios::scenario_e;
    "scenario.f", Full, ["AEVC-REC-0002", "AEVC-REC-0003", "AEVC-AUTH-0006", "AEVC-EXE-0010"], scenarios::scenario_f;
    "scenario.g", Full, ["AEVC-XCH-0003", "AEVC-EVD-0003", "AEVC-EVD-0004"], scenarios::scenario_g;
    "scenario.h", Full, ["AEVC-POL-0007", "AEVC-POL-0008", "AEVC-EVD-0001", "AEVC-EVD-0003"], scenarios::scenario_h;
    "scenario.i", Full, ["AEVC-VRF-0003", "AEVC-AUTH-0005", "AEVC-LIFE-0004"], scenarios::scenario_i;
    "scenario.j", Full, ["AEVC-PRO-0001", "AEVC-CAP-0005", "AEVC-POL-0001"], scenarios::scenario_j;
    "scenario.k", Full, ["AEVC-XCH-0001", "AEVC-XCH-0005", "AEVC-XCH-0006", "AEVC-XCH-0007", "AEVC-BSL-0003"], scenarios_large::scenario_k;
    "scenario.l", Full, ["AEVC-PRO-0001", "AEVC-AUTH-0005", "AEVC-EXE-0005", "AEVC-CAP-0004"], scenarios::scenario_l;
    "scenario.n", Full, ["AEVC-PRO-0001", "AEVC-BSL-0002", "AEVC-BSL-0003"], scenarios_domain::scenario_n;
    "scenario.o", Full, ["AEVC-POL-0008", "AEVC-EXT-0011", "AEVC-CMP-0006"], scenarios_domain::scenario_o;
    "scenario.p", Full, ["AEVC-CAP-0003", "AEVC-CAP-0004", "AEVC-CAP-0005", "AEVC-CAP-0009", "AEVC-AUTH-0007"], scenarios::scenario_p;
    "scenario.q", Full, ["AEVC-QRY-0005", "AEVC-REC-0005"], scenarios_index::scenario_q;
    "scenario.r", Full, ["AEVC-AUTH-0005", "AEVC-AUTH-0006", "AEVC-AUTH-0008", "AEVC-EXE-0010"], scenarios::scenario_r;
    "scenario.s", Full, ["AEVC-XCH-0006", "AEVC-XCH-0007", "AEVC-REC-0003"], scenarios_partial::scenario_s;
}
