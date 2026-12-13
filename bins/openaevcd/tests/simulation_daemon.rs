//! Daemon-backed deterministic simulator (plan §16.1; M11 step 7f, phase 2).
//!
//! The same independent reference model, seeded generator and actor policy as the in-process
//! simulator (`crates/openaevc-testkit/tests/sim/mod.rs`; the model never calls runtime code)
//! drive a real `openaevcd` process through its public HTTP transport:
//!
//! - every command is signed once (real-time `issued_at`) and sent over the transport; the
//!   model predicts success or the exact error code before it runs, and every served pack is
//!   compared with the model after every step;
//! - accepted envelopes are resent identically at random (request replay: the original receipt,
//!   no state change);
//! - the daemon is killed (SIGKILL) and restarted between steps, and also **while an
//!   accepted-predicted command is in flight**; the identical envelope is then resent and must
//!   succeed whichever side of its commit the kill fell on;
//! - at the end: the journal oracle over the transport (contiguous, each applied effect once,
//!   as many as the model holds), then, with the daemon stopped, integrity and aggregate-state
//!   verification of its data root.
//!
//! Time: the in-process simulator runs on a fixed virtual clock; here the daemon runs on real
//! time. Leases are configured to one hour so that real time cannot expire them during a run (the
//! model does not yet cover lease expiry). Wall-clock durations are recorded per run.
//!
//! Scope at this step: the model's lifecycle operations (create, add work, start, submit,
//! complete, cancel, seal, reopen, qualify, promote, abandon, Baseline). Leases and expiry,
//! grants and revocation, policy, evidence origin, dependencies and quarantine are NOT yet
//! modelled here.
//!
//! `AEVC_DAEMON_SIM_SEEDS=<n>` widens the seed range; `AEVC_DAEMON_SIM_SEED=<hex>` replays one
//! seed and prints its trace. A failing seed's trace is written under `tests/sim-failures/`.

#[allow(unused_imports)]
#[path = "../../../crates/openaevc-testkit/tests/sim/mod.rs"]
mod sim;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::process::Command as Proc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use openaevc::crypto::SigningKey;
use openaevc::protocol::*;
use openaevc::store::{SqliteOptions, SqliteStore, Store};
use openaevc::transport::client::Endpoint;
use openaevc_conformance::ctx::{exe_name, Member, Ns};
use openaevc_conformance::lifecycle::{Lifecycle, ReferenceDaemon};
use openaevc_conformance::{Ctx, Target};
use openaevc_sdk::{OpenAevcClient, TypedClient};
use openaevc_testkit::Extensions;
use serde_json::Value;
use sim::{ActorState, Expect, Model, Op, Rng};

const BIN: &str = env!("CARGO_BIN_EXE_openaevcd");

#[derive(Debug, Default, Clone, Copy)]
struct Stats {
    steps: usize,
    accepted: usize,
    rejected: usize,
    replays: usize,
    kills_between: usize,
    kills_in_flight: usize,
    /// Kills while an external verification was in flight (step 7h).
    kills_external: usize,
    /// Concurrent bursts and the calls in them (step 7h).
    bursts: usize,
    concurrent_calls: usize,
    wall_ms: u128,
    slowest_step_ms: u128,
}

impl Stats {
    fn add(&mut self, o: &Stats) {
        self.steps += o.steps;
        self.accepted += o.accepted;
        self.rejected += o.rejected;
        self.replays += o.replays;
        self.kills_between += o.kills_between;
        self.kills_in_flight += o.kills_in_flight;
        self.kills_external += o.kills_external;
        self.bursts += o.bursts;
        self.concurrent_calls += o.concurrent_calls;
        self.wall_ms += o.wall_ms;
        self.slowest_step_ms = self.slowest_step_ms.max(o.slowest_step_ms);
    }
}

struct Cfg {
    actors: usize,
    steps: usize,
    max_packs: usize,
    /// Percentage of steps preceded by a kill and restart.
    kill_between_pct: u64,
    /// Percentage of accepted-predicted commands killed while in flight.
    kill_in_flight_pct: u64,
    /// Percentage of steps that are a burst of concurrent commands (step 7h; full model only).
    burst_pct: u64,
}

/// One Namespace: its root and actors, its own independent model and accepted envelopes.
struct Space {
    ns: Ns,
    actors: Vec<Member>,
    /// Per model grant (parallel to `Model::grants`): its ID.
    grants: Vec<GrantId>,
    state: Vec<ActorState>,
    model: Model,
    accepted: Vec<(Value, Digest)>,
}

struct DaemonSim {
    rt: tokio::runtime::Runtime,
    _ext: Extensions,
    _dir: tempfile::TempDir,
    daemon: Arc<ReferenceDaemon>,
    cx: Arc<Ctx>,
    sp: Vec<Space>,
    /// Step 7h: authority, policy, verification, evidence and external invocations are modelled
    /// (otherwise the step-7f lifecycle model, without authority).
    full: bool,
    /// Origin of the real-time (monotonic) intervals of concurrent calls. Real time is only
    /// observed here; the model has no clock in the daemon simulator.
    origin: Instant,
    trace: String,
    stats: Stats,
}

impl DaemonSim {
    fn new(actors: usize) -> Self {
        Self::build(actors, 1, false)
    }

    fn build(actors: usize, spaces: usize, full: bool) -> Self {
        let ext = Extensions::install();
        let dir = tempfile::tempdir().unwrap();
        let (config, admin, data) = (
            dir.path().join("openaevcd.toml"),
            dir.path().join("admin.json"),
            dir.path().join("data"),
        );
        let out = Proc::new(BIN)
            .args(["init", "--data-root"])
            .arg(&data)
            .arg("--config-out")
            .arg(&config)
            .arg("--admin-key-out")
            .arg(&admin)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text: String = std::fs::read_to_string(&config)
            .unwrap()
            .replace("[listen]", "[listen]\ntcp = \"127.0.0.1:0\"")
            .replace(
                "[extensions]\ndirectories = []",
                &format!(
                    "[extensions]\ndirectories = [{:?}]",
                    ext.dir.path().display().to_string()
                ),
            )
            .lines()
            .map(|l| match l.split(" = ").next() {
                // Real time must not expire a lease during a run: the model has no expiry here.
                Some("lease_ms") => "lease_ms = 3600000".to_owned(),
                _ => l.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&config, text + "\n").unwrap();
        let daemon = Arc::new(ReferenceDaemon::new(BIN.into(), config, data));
        let addr = daemon.launch().unwrap();
        let a: Value = serde_json::from_str(&std::fs::read_to_string(&admin).unwrap()).unwrap();
        let s = a["seed"].as_str().unwrap();
        let seed: [u8; 32] = (0..32)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let cx = Arc::new(Ctx::new(
            Target::remote(
                Endpoint::Tcp(addr),
                Arc::new(SigningKey::from_seed(seed)),
                a["id"].as_str().unwrap().parse().unwrap(),
                Some(ext.dir.path().to_path_buf()),
                10,
            )
            .with_lifecycle(daemon.clone()),
        ));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let partial = std::fs::read(ext.dir.path().join(exe_name("conformance-fixture-partial")))
            .expect("partial fixture");
        let sp = rt.block_on(async {
            let mut out = vec![];
            for _ in 0..spaces {
                let ns = cx.namespace().await.unwrap();
                cx.setup_kv(&ns).await.unwrap();
                if full {
                    // Unconfined (the daemon's default runner): class `external` (EXT-0014).
                    ns.root
                        .register_extension(
                            &exe_name("conformance-fixture-partial"),
                            openaevc::crypto::sha256(&partial),
                            vec![],
                            true,
                        )
                        .await
                        .unwrap();
                }
                let mut model = Model {
                    external_verifiers: full,
                    ..Model::default()
                };
                let (mut members, mut grants) = (vec![], vec![]);
                for a in 0..actors {
                    let m = cx.member(&ns).await.unwrap();
                    let (g, _) = cx.grant(&ns, m.id, sim::ACTIONS).await.unwrap();
                    members.push(m);
                    grants.push(g);
                    if full {
                        model.issue_root(a);
                    }
                }
                out.push(Space {
                    ns,
                    state: vec![ActorState::default(); members.len()],
                    actors: members,
                    grants,
                    model,
                    accepted: vec![],
                });
            }
            out
        });
        DaemonSim {
            rt,
            _ext: ext,
            _dir: dir,
            daemon,
            cx,
            sp,
            full,
            origin: Instant::now(),
            trace: String::new(),
            stats: Stats::default(),
        }
    }

    fn log(&mut self, line: String) {
        let _ = writeln!(self.trace, "{line}");
    }

    fn predict(&self, i: usize, actor: usize, op: &Op) -> Expect {
        let m = &self.sp[i].model;
        if self.full {
            m.predict_by((!sim::is_root(op)).then_some(actor), op)
        } else {
            m.predict(op)
        }
    }

    /// The command for `op` in space `i`, and the ID of a grant it issues.
    fn command(&self, i: usize, op: &Op) -> Result<(Command, Option<GrantId>), String> {
        let sp = &self.sp[i];
        let m = &sp.model;
        let baseline = |b: usize| Some(BaselineContext::Baseline(m.baseline_ids[b]));
        Ok(match op {
            Op::Baseline { members } => (
                Command::CreateBaseline {
                    members: members
                        .iter()
                        .map(|p| m.pack(*p).promoted.expect("promoted member"))
                        .collect(),
                    edges: vec![],
                    policies: vec![],
                    metadata: BTreeMap::new(),
                },
                None,
            ),
            Op::CreateIn { baseline: b } => (
                Command::CreateChangePack {
                    spec: PackSpec {
                        baseline_context: baseline(*b),
                        ..PackSpec::default()
                    },
                },
                None,
            ),
            Op::Rebase {
                pack,
                eg,
                baseline: b,
            } => (
                Command::ReopenChangePack {
                    pack: *pack,
                    expected_generation: *eg,
                    baseline_context: baseline(*b),
                },
                None,
            ),
            Op::Claim { pack, g } => (
                Command::RegisterEvidence {
                    pack: *pack,
                    generation: *g,
                    candidate: m.pack(*pack).candidate.ok_or("claim without candidate")?,
                    kind: "org.example.claim".into(),
                    payload: Blob {
                        media_type: "application/json".into(),
                        data: br#"{"tests":"passed","kv.expect":"PASS"}"#.to_vec(),
                    },
                    schema: None,
                    sources: vec![],
                    extension: None,
                    payload_ref: None,
                },
                None,
            ),
            Op::Revoke { actor } => (
                Command::RevokeCapabilityGrant {
                    grant: sp.grants[m.current[*actor].ok_or("no current grant")?],
                    reason: None,
                },
                None,
            ),
            Op::Regrant { actor } => {
                let body = self.cx.grant_body(
                    sp.ns.id,
                    sp.ns.root_id,
                    sp.actors[*actor].id,
                    sim::ACTIONS,
                    None,
                    2,
                );
                let id = body.id;
                let grant = openaevc::authority::sign_grant(body, sp.ns.root_key.as_ref())
                    .map_err(|e| e.to_string())?;
                (Command::IssueCapabilityGrant { grant }, Some(id))
            }
            Op::Verify { pack, g, rerun, .. } | Op::Partial { pack, g, rerun, .. } => {
                let mut cmd = sim::command_with(op, |_, _, _| unreachable!());
                if *rerun {
                    // AEVC-EXT-0014: name the latest INDETERMINATE invocation of this verifier
                    // on this subject.
                    let verifier = match op {
                        Op::Partial { .. } => sim::PARTIAL_CHECK,
                        _ => "kv.expect",
                    };
                    let inv = self
                        .events(i)?
                        .iter()
                        .rev()
                        .find(|e| {
                            e["kind"] == "extension.invocation_indeterminate"
                                && e["body"]["pack"] == pack.to_string()
                                && e["body"]["generation"] == serde_json::json!(g)
                                && e["body"]["verifier"] == verifier
                        })
                        .and_then(|e| e["body"]["invocation"].as_str().map(str::to_owned));
                    if let Command::RunVerification { rerun_of, .. } = &mut cmd {
                        *rerun_of = inv;
                    }
                }
                (cmd, None)
            }
            _ => (
                sim::command_with(op, |pack, eg, wu| {
                    self.cx
                        .execution_request(pack, eg, wu, &["kv.set", "kv.delete"])
                }),
                None,
            ),
        })
    }

    /// The signed envelope: root commands by the Namespace root, the rest by the actor.
    fn envelope(&self, i: usize, actor: usize, cmd: Command, op: &Op) -> Result<Value, String> {
        let sp = &self.sp[i];
        let (key, id) = if sim::is_root(op) {
            (&sp.ns.root_key, sp.ns.root_id)
        } else {
            (&sp.actors[actor].key, sp.actors[actor].id)
        };
        self.cx.envelope_value(key, id, Some(sp.ns.id), cmd)
    }

    fn send(&self, env: Value) -> Result<CommandReceipt, ProtocolError> {
        let cx = self.cx.clone();
        self.rt
            .block_on(async move { cx.target.command_value(env).await })
    }

    /// SIGKILL, then start again on the same data root and endpoint.
    fn kill_and_restart(&self) -> Result<(), String> {
        self.daemon.stop()?;
        self.daemon.start()
    }

    /// Every space's served packs against its own model (Namespace isolation included).
    fn compare(&self) -> Result<(), String> {
        for (i, sp) in self.sp.iter().enumerate() {
            let root = sp.ns.root.clone();
            sim::compare_with(&sp.model, |id| {
                let c = root.clone();
                self.rt
                    .block_on(async move {
                        c.query(Query::GetChangePack {
                            pack: id,
                            generation: None,
                        })
                        .await
                    })
                    .map_err(|e| format!("GetChangePack: {e}"))
                    .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            })
            .map_err(|e| format!("Namespace {i}: {e}"))?;
        }
        Ok(())
    }

    fn step(&mut self, rng: &mut Rng, actor: usize, op: Op, cfg: &Cfg) -> Result<(), String> {
        self.step_in(0, rng, actor, op, cfg)
    }

    fn step_in(
        &mut self,
        i: usize,
        rng: &mut Rng,
        actor: usize,
        op: Op,
        cfg: &Cfg,
    ) -> Result<(), String> {
        let n = self.stats.steps;
        self.stats.steps += 1;
        let issuer = (self.full && !sim::is_root(&op)).then_some(actor);
        let want: Expect = self.predict(i, actor, &op);
        let desc = format!("N{i} {}", self.sp[i].model.describe(&op));
        let (cmd, new_grant) = self.command(i, &op)?;
        let env = self.envelope(i, actor, cmd, &op)?;
        let external = self.sp[i].model.external(&op);
        let t0 = Instant::now();
        let kill = want.is_ok() && rng.chance(cfg.kill_in_flight_pct);
        let got = if kill {
            let cx = self.cx.clone();
            let first = env.clone();
            let inflight = self
                .rt
                .spawn(async move { cx.target.command_value(first).await });
            std::thread::sleep(Duration::from_millis(rng.below(40) as u64));
            self.kill_and_restart()?;
            let first = self.rt.block_on(inflight).map_err(|e| e.to_string())?;
            self.stats.kills_in_flight += 1;
            self.stats.kills_external += usize::from(external);
            // The client may never have seen a response: it resends the identical envelope.
            let again = self.send(env.clone());
            if let (Ok(a), Ok(b)) = (&first, &again) {
                if a.receipt != b.receipt {
                    return Err(format!(
                        "step {n}: {desc}: the resend after a kill returned another receipt"
                    ));
                }
            }
            self.log(format!(
                "     kill in flight: first {}",
                first
                    .as_ref()
                    .map_or_else(|e| format!("{:?}", e.code), |_| "OK".into())
            ));
            again
        } else {
            self.send(env.clone())
        };
        let ms = t0.elapsed().as_millis();
        self.stats.slowest_step_ms = self.stats.slowest_step_ms.max(ms);
        self.log(format!(
            "{n:4} a{actor} {desc:<30} want {:<22} got {}{} ({ms} ms)",
            sim::fmt_expect(&want),
            match &got {
                Ok(_) => "OK".into(),
                Err(e) => format!("{:?}", e.code),
            },
            if kill {
                "  [killed in flight, resent]"
            } else {
                ""
            },
        ));
        let sp = &mut self.sp[i];
        match (&want, got) {
            (Ok(()), Ok(r)) => {
                sp.model
                    .apply_by(issuer, &op, &r)
                    .map_err(|e| format!("step {n}: {e}"))?;
                if let Some(g) = new_grant {
                    sp.grants.push(g);
                }
                if !sim::is_root(&op) {
                    sp.state[actor].after_accept(&sp.model, &op, &r);
                }
                sp.accepted.push((env, r.receipt));
                self.stats.accepted += 1;
            }
            // AEVC-EXT-0014: a kill after the invocation's start commit and before its outcome
            // commit leaves it INDETERMINATE (recovery marks it); the resend, signed before that
            // invocation existed, cannot name it. Which side of the commits the kill fell on is
            // not observable beforehand, so the resend's answer decides: a run (completed, or a
            // replayed receipt) or this CONFLICT.
            (Ok(()), Err(e)) if kill && external && e.code == ErrorCode::Conflict => {
                sp.model.indeterminate(&op);
                self.stats.rejected += 1;
                self.log("     [INDETERMINATE after the kill; resend CONFLICT]".into());
            }
            (Err(c), Err(e)) if *c == e.code => {
                sp.model.reject(&op, e.code);
                if !sim::is_root(&op) {
                    sp.state[actor].after_reject(&op);
                    sp.state[actor].drop_dead(&sp.model);
                }
                self.stats.rejected += 1;
            }
            (_, got) => {
                return Err(format!(
                    "step {n}: {desc}: model expects {}, daemon answered {}",
                    sim::fmt_expect(&want),
                    match got {
                        Ok(r) => format!("OK {:?}", r.result),
                        Err(e) => format!("{:?}: {}", e.code, e.message),
                    }
                ))
            }
        }
        self.compare().map_err(|e| format!("after step {n}: {e}"))
    }

    /// Step 7h: a burst of concurrent commands from distinct actors of space `i`, each chosen
    /// from the model as its actor last saw it, sent at once. Invocation and response times are
    /// real (monotonic) and recorded; the outcome must be linearizable against the model
    /// (`sim::linearize`). External verifications are left out of bursts: two concurrent runs
    /// of one verifier on one subject may legitimately refuse each other while the first is
    /// STARTED, which the model does not represent.
    fn burst(&mut self, i: usize, rng: &mut Rng, cfg: &Cfg) -> Result<(), String> {
        let n = self.stats.steps;
        self.stats.steps += 1;
        self.stats.bursts += 1;
        let k = 2 + rng.below(self.sp[i].actors.len() - 1);
        let mut who: Vec<usize> = (0..self.sp[i].actors.len()).collect();
        for j in (1..who.len()).rev() {
            who.swap(j, rng.below(j + 1));
        }
        let mut calls = vec![];
        for &a in &who[..k] {
            let sp = &self.sp[i];
            let mut op = sim::choose_ext(&sp.model, &sp.state[a], rng, cfg.max_packs);
            if matches!(
                op,
                Op::Advance { .. } | Op::Regrant { .. } | Op::Verify { .. } | Op::Partial { .. }
            ) {
                op = sim::choose(&sp.model, &sp.state[a], rng, cfg.max_packs);
            }
            let (cmd, _) = self.command(i, &op)?;
            let env = self.envelope(i, a, cmd, &op)?;
            calls.push((a, op, env));
        }
        let origin = self.origin;
        let tasks: Vec<_> = calls
            .iter()
            .map(|(_, _, env)| {
                let (cx, env) = (self.cx.clone(), env.clone());
                self.rt.spawn(async move {
                    let inv = origin.elapsed().as_nanos() as u64;
                    let r = cx.target.command_value(env).await;
                    (inv, origin.elapsed().as_nanos() as u64, r)
                })
            })
            .collect();
        let mut done = vec![];
        for ((a, op, env), t) in calls.into_iter().zip(tasks) {
            let (inv, ret, r) = self.rt.block_on(t).map_err(|e| e.to_string())?;
            done.push((
                env,
                sim::Call {
                    actor: a,
                    issuer: (!sim::is_root(&op)).then_some(a),
                    op,
                    inv,
                    ret,
                    res: r.map_err(|e| e.code),
                },
            ));
        }
        let lines: Vec<String> = done
            .iter()
            .map(|(_, c)| {
                format!(
                    "     || a{} {:<30} [{} .. {}] µs {}",
                    c.actor,
                    self.sp[i].model.describe(&c.op),
                    c.inv / 1000,
                    c.ret / 1000,
                    match &c.res {
                        Ok(r) => format!("OK seq {}", r.first_seq),
                        Err(e) => format!("{e:?}"),
                    }
                )
            })
            .collect();
        self.log(format!("{n:4} N{i} burst of {k}"));
        for l in lines {
            self.log(l);
        }
        // Sorted by invocation here, so `linearize`'s own (stable) sort keeps calls and
        // envelopes aligned.
        done.sort_by_key(|(_, c)| c.inv);
        let (envs, mut calls): (Vec<Value>, Vec<sim::Call>) = done.into_iter().unzip();
        let after = sim::linearize(&self.sp[i].model, &mut calls)
            .map_err(|e| format!("step {n}: burst not linearizable: {e}"))?;
        let sp = &mut self.sp[i];
        sp.model = after;
        for (c, env) in calls.iter().zip(envs) {
            match &c.res {
                Ok(r) => {
                    if !sim::is_root(&c.op) {
                        sp.state[c.actor].after_accept(&sp.model, &c.op, r);
                    }
                    sp.accepted.push((env, r.receipt));
                    self.stats.accepted += 1;
                }
                Err(_) => {
                    if !sim::is_root(&c.op) {
                        sp.state[c.actor].after_reject(&c.op);
                    }
                    self.stats.rejected += 1;
                }
            }
        }
        self.stats.concurrent_calls += calls.len();
        self.compare().map_err(|e| format!("after burst {n}: {e}"))
    }

    fn replay(&mut self, rng: &mut Rng) -> Result<(), String> {
        let i = rng.below(self.sp.len());
        if self.sp[i].accepted.is_empty() {
            return Ok(());
        }
        let j = rng.below(self.sp[i].accepted.len());
        self.replay_in(i, j)
    }

    fn replay_at(&mut self, j: usize) -> Result<(), String> {
        self.replay_in(0, j)
    }

    /// Resends the `j`-th accepted envelope of space `i`: the original receipt, no state change.
    fn replay_in(&mut self, i: usize, j: usize) -> Result<(), String> {
        let n = self.stats.steps;
        self.stats.steps += 1;
        self.stats.replays += 1;
        let (env, receipt) = self.sp[i].accepted[j].clone();
        let got = self.send(env);
        self.log(format!("{n:4} N{i} replay of an accepted envelope"));
        match got {
            Ok(r) if r.receipt == receipt => {}
            Ok(r) => {
                return Err(format!(
                    "step {n}: replay returned another receipt {}",
                    r.receipt
                ))
            }
            Err(e) => return Err(format!("step {n}: replay refused: {e}")),
        }
        self.compare().map_err(|e| format!("after replay {n}: {e}"))
    }

    /// Every journal event of space `i`, paged over the transport.
    fn events(&self, i: usize) -> Result<Vec<Value>, String> {
        let mut out: Vec<Value> = vec![];
        loop {
            let after = out.last().and_then(|e| e["sequence"].as_u64()).unwrap_or(0);
            let c = self.sp[i].ns.root.clone();
            let page = self
                .rt
                .block_on(async move {
                    c.query(Query::ListEvents {
                        after,
                        limit: None,
                        kinds: vec![],
                    })
                    .await
                })
                .map_err(|e| e.to_string())?;
            let page: Vec<Value> = serde_json::from_value(page).map_err(|e| e.to_string())?;
            if page.is_empty() {
                return Ok(out);
            }
            out.extend(page);
        }
    }

    /// The journal oracle of every space over the transport (and, for the full model, exactly
    /// the modelled verification results); then, with the daemon stopped, integrity and
    /// aggregate-state verification of its data root.
    fn finish(&mut self) -> Result<(), String> {
        for i in 0..self.sp.len() {
            let events = self.events(i)?;
            sim::journal_oracle(&events, &self.sp[i].model).map_err(|e| format!("N{i}: {e}"))?;
            if self.full {
                for (id, p) in &self.sp[i].model.packs {
                    let c = self.sp[i].ns.root.clone();
                    let id = *id;
                    let v = self
                        .rt
                        .block_on(async move {
                            c.query(Query::ListPackResults {
                                pack: id,
                                result: Some(ResultType::Verification),
                                generation: None,
                                after: None,
                                limit: None,
                            })
                            .await
                        })
                        .map_err(|e| e.to_string())?;
                    let served = v["results"].as_array().map_or(0, Vec::len);
                    if served != p.results.len() + p.partial_results {
                        return Err(format!(
                            "N{i}: {served} verification results served, model {}",
                            p.results.len() + p.partial_results
                        ));
                    }
                }
            }
        }
        self.daemon.stop()?;
        let store = SqliteStore::open(self.daemon.data_root(), SqliteOptions::default())
            .map_err(|e| e.to_string())?;
        let report = store.verify_integrity().map_err(|e| e.to_string())?;
        if !report.problems.is_empty() {
            return Err(format!("integrity: {:?}", report.problems));
        }
        for sp in &self.sp {
            let state =
                openaevc::store::verify_state(&store, &sp.ns.id).map_err(|e| e.to_string())?;
            if !state.is_empty() {
                return Err(format!("state verification: {} problems", state.len()));
            }
        }
        Ok(())
    }

    fn run(&mut self, seed: u64, cfg: &Cfg) -> Result<Stats, String> {
        let started = Instant::now();
        let mut rng = Rng::new(seed);
        for _ in 0..cfg.steps {
            if rng.chance(cfg.kill_between_pct) {
                self.kill_and_restart()?;
                self.stats.kills_between += 1;
                self.log("     killed and restarted between steps".into());
                self.compare()
                    .map_err(|e| format!("after a restart: {e}"))?;
            }
            if rng.chance(5) {
                self.replay(&mut rng)?;
                continue;
            }
            let i = rng.below(self.sp.len());
            if self.full && cfg.actors > 1 && rng.chance(cfg.burst_pct) {
                self.burst(i, &mut rng, cfg)?;
                continue;
            }
            let a = rng.below(self.sp[i].actors.len());
            let sp = &self.sp[i];
            let op = if self.full {
                // No controlled clock here: an Advance becomes an ordinary choice.
                match sim::choose_ext(&sp.model, &sp.state[a], &mut rng, cfg.max_packs) {
                    Op::Advance { .. } => {
                        sim::choose(&sp.model, &sp.state[a], &mut rng, cfg.max_packs)
                    }
                    op => op,
                }
            } else {
                sim::choose(&sp.model, &sp.state[a], &mut rng, cfg.max_packs)
            };
            self.step_in(i, &mut rng, a, op, cfg)?;
        }
        self.finish()?;
        self.stats.wall_ms = started.elapsed().as_millis();
        Ok(self.stats)
    }
}

fn seeds(default: u64) -> Vec<u64> {
    if let Ok(s) = std::env::var("AEVC_DAEMON_SIM_SEED") {
        return vec![u64::from_str_radix(s.trim_start_matches("0x"), 16).expect("hex seed")];
    }
    let n = std::env::var("AEVC_DAEMON_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default);
    (0..n).map(|i| 0xda3e_0000 + i).collect()
}

/// Model accuracy first (before randomized exploration): a fixed sequence whose outcomes are
/// written out by hand from the normative lifecycle rules, independently of the model. The
/// model must predict exactly these, and the daemon must answer exactly what the model predicts.
#[test]
fn daemon_model_agrees_on_known_transitions() {
    use ErrorCode::*;
    let mut s = DaemonSim::new(1);
    let cfg = Cfg {
        actors: 1,
        steps: 0,
        max_packs: 1,
        kill_between_pct: 0,
        kill_in_flight_pct: 0,
        burst_pct: 0,
    };
    let mut rng = Rng::new(0);
    let mut run = |s: &mut DaemonSim, op: Op, expected: Result<(), ErrorCode>| {
        assert_eq!(
            s.sp[0].model.predict(&op),
            expected,
            "model vs hand-written rule: {op:?}"
        );
        s.step(&mut rng, 0, op, &cfg)
            .unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    };
    run(&mut s, Op::Create, Ok(()));
    let pack = s.sp[0].model.packs[0].0;
    let g = s.sp[0].model.pack(pack).generation;
    run(
        &mut s,
        Op::AddWork { pack, eg: g + 1 },
        Err(StaleGeneration),
    );
    run(&mut s, Op::AddWork { pack, eg: g }, Ok(()));
    let g = s.sp[0].model.pack(pack).generation;
    let wu = s.sp[0].state[0].wu.unwrap().1;
    run(&mut s, Op::Start { pack, wu, eg: g }, Ok(()));
    let (exec, lease) = s.sp[0].state[0].exec.unwrap();
    let submit = |v: &str| Op::Submit {
        exec,
        lease,
        key: "a".into(),
        value: Some(v.into()),
    };
    run(&mut s, submit("1"), Ok(()));
    run(&mut s, Op::Complete { exec, lease }, Ok(()));
    run(&mut s, submit("2"), Err(InvalidTransition));
    run(&mut s, Op::Promote { pack, g }, Err(NotQualified));
    run(&mut s, Op::Seal { pack, eg: g }, Ok(()));
    run(&mut s, Op::Seal { pack, eg: g }, Err(InvalidTransition));
    run(&mut s, Op::Qualify { pack, g }, Ok(()));
    run(&mut s, Op::Promote { pack, g }, Ok(()));
    run(&mut s, Op::Promote { pack, g }, Err(ImmutableObject));
    run(&mut s, Op::Reopen { pack, eg: g }, Err(ImmutableObject));
    run(&mut s, Op::Abandon { pack, eg: g }, Err(ImmutableObject));
    // Request replay: the first accepted envelope (Create) and the promotion, resent identically,
    // return their original receipts and change nothing.
    for i in [0, s.sp[0].accepted.len() - 1] {
        s.replay_at(i)
            .unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    }
    assert_eq!(
        s.sp[0].model.packs.len(),
        1,
        "a replayed Create made no second pack"
    );
    s.finish().unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    println!("{}", s.trace);
}

/// Seeded randomized schedules against the daemon, with request replays, kills between steps
/// and kills while accepted commands are in flight.
#[test]
fn daemon_randomized_interleavings_with_kills() {
    let cfg = Cfg {
        actors: 3,
        steps: 40,
        max_packs: 3,
        kill_between_pct: 4,
        kill_in_flight_pct: 10,
        burst_pct: 0,
    };
    let mut totals = Stats::default();
    for seed in seeds(3) {
        let mut s = DaemonSim::new(cfg.actors);
        match s.run(seed, &cfg) {
            Ok(st) => {
                println!("seed {seed:#x}: {st:?}");
                totals.steps += st.steps;
                totals.accepted += st.accepted;
                totals.rejected += st.rejected;
                totals.replays += st.replays;
                totals.kills_between += st.kills_between;
                totals.kills_in_flight += st.kills_in_flight;
                totals.wall_ms += st.wall_ms;
                totals.slowest_step_ms = totals.slowest_step_ms.max(st.slowest_step_ms);
                if std::env::var("AEVC_DAEMON_SIM_SEED").is_ok() {
                    println!("{}", s.trace);
                }
            }
            Err(e) => {
                let path = sim::persist_failure("daemon", seed, &e, &s.trace);
                panic!("seed {seed:#x} failed: {e}\ntrace: {}", path.display());
            }
        }
    }
    println!("daemon simulator (real time): {totals:?}");
    assert!(
        totals.accepted > 0 && totals.rejected > 0,
        "both outcomes exercised"
    );
    assert!(totals.kills_in_flight > 0, "kills in flight exercised");
}

// ---------------------------------------------------------------------------------------------
// Step 7h, phase 3: two Namespaces; authority, policy, verification, evidence and external
// invocations through the API; concurrent bursts checked for linearizability; kills between
// and during commands (including external verifications); real time only observed.

/// Hand-written outcomes (spec, before the model) through the daemon, in two Namespaces:
/// - an actor of Namespace 0 is an unknown caller in Namespace 1 (`UNAUTHORIZED`, AEVC-AUTH-0001),
///   and a pack of Namespace 1 does not exist in Namespace 0 (`NOT_FOUND`);
/// - a revocation in Namespace 0 leaves the same-numbered actor of Namespace 1 unaffected;
/// - the gate, a host verification, a class-3 claim that disqualifies, re-qualification;
/// - a complete partial-fixture result followed by a crash: `EXTENSION_FAILED`, INDETERMINATE,
///   `CONFLICT` without `rerun_of`, PASS with it (AEVC-EXT-0014/0020);
/// - promotion; then a daemon kill and restart, after which every served pack still equals the
///   model and both journals pass the oracle.
#[test]
fn daemon_model_agrees_on_authority_policy_and_namespaces() {
    use ErrorCode::*;
    let mut s = DaemonSim::build(2, 2, true);
    let cfg = Cfg {
        actors: 2,
        steps: 0,
        max_packs: 2,
        kill_between_pct: 0,
        kill_in_flight_pct: 0,
        burst_pct: 0,
    };
    let mut rng = Rng::new(0);
    let mut run = |s: &mut DaemonSim, i: usize, a: usize, op: Op, expected: Expect| {
        assert_eq!(
            s.predict(i, a, &op),
            expected,
            "model vs hand-written rule: N{i} {op:?}"
        );
        s.step_in(i, &mut rng, a, op, &cfg)
            .unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    };
    run(&mut s, 0, 0, Op::Create, Ok(()));
    run(&mut s, 1, 0, Op::Create, Ok(()));
    let (p0, p1) = (s.sp[0].model.packs[0].0, s.sp[1].model.packs[0].0);
    // Cross-Namespace requests, sent directly (no model: they touch no modelled state).
    let m0 = &s.sp[0].actors[0];
    let foreign =
        s.cx.envelope_value(
            &m0.key,
            m0.id,
            Some(s.sp[1].ns.id),
            Command::CreateChangePack {
                spec: PackSpec::default(),
            },
        )
        .unwrap();
    assert_eq!(
        s.send(foreign).unwrap_err().code,
        Unauthorized,
        "AEVC-AUTH-0001"
    );
    let wrong_pack =
        s.cx.envelope_value(
            &m0.key,
            m0.id,
            Some(s.sp[0].ns.id),
            Command::AddWorkUnit {
                pack: p1,
                expected_generation: 1,
                kind: "org.example.task".into(),
                spec: None,
                depends_on: vec![],
            },
        )
        .unwrap();
    assert_eq!(
        s.send(wrong_pack).unwrap_err().code,
        NotFound,
        "Namespace isolation"
    );
    s.compare().unwrap();

    // Authority is per Namespace.
    run(&mut s, 0, 1, Op::Revoke { actor: 1 }, Ok(()));
    run(&mut s, 0, 1, Op::Create, Err(CapabilityRevoked));
    run(&mut s, 1, 1, Op::Create, Ok(()));
    run(&mut s, 0, 1, Op::Regrant { actor: 1 }, Ok(()));
    run(&mut s, 0, 1, Op::Create, Ok(()));

    // Policy, verification and evidence in Namespace 0.
    run(&mut s, 0, 0, Op::Gate, Ok(()));
    run(&mut s, 0, 0, Op::AddWork { pack: p0, eg: 1 }, Ok(()));
    let wu = s.sp[0].state[0].wu.unwrap().1;
    run(
        &mut s,
        0,
        0,
        Op::Start {
            pack: p0,
            wu,
            eg: 2,
        },
        Ok(()),
    );
    let (x, l) = s.sp[0].state[0].exec.unwrap();
    let submit = Op::Submit {
        exec: x,
        lease: l,
        key: "a".into(),
        value: Some("1".into()),
    };
    run(&mut s, 0, 0, submit, Ok(()));
    run(&mut s, 0, 0, Op::Complete { exec: x, lease: l }, Ok(()));
    run(&mut s, 0, 0, Op::Seal { pack: p0, eg: 2 }, Ok(()));
    run(&mut s, 0, 0, Op::Qualify { pack: p0, g: 2 }, Ok(())); // DENY: no PASS yet
    assert_eq!(s.sp[0].model.pack(p0).state, PackState::Sealed);
    let verify = |rerun| Op::Verify {
        pack: p0,
        g: 2,
        key: "a".into(),
        value: Some("1".into()),
        rerun,
    };
    run(&mut s, 0, 0, verify(false), Ok(())); // PASS
    run(&mut s, 0, 0, Op::Qualify { pack: p0, g: 2 }, Ok(()));
    assert_eq!(s.sp[0].model.pack(p0).state, PackState::Qualified);
    run(&mut s, 0, 0, Op::Claim { pack: p0, g: 2 }, Ok(())); // a new fact disqualifies
    assert_eq!(s.sp[0].model.pack(p0).state, PackState::Sealed);
    let partial = |variant, rerun| Op::Partial {
        pack: p0,
        g: 2,
        variant,
        rerun,
    };
    run(
        &mut s,
        0,
        0,
        partial("complete-then-crash", false),
        Err(ExtensionFailed),
    );
    run(
        &mut s,
        0,
        0,
        partial("complete-then-exit", false),
        Err(Conflict),
    );
    run(&mut s, 0, 0, partial("complete-then-exit", true), Ok(()));
    // A daemon kill while an external verification is in flight. Where it lands is real-time
    // dependent, so there is no hand-written outcome: the resend either returns the run's
    // receipt (completed, or not yet started) or CONFLICT (INDETERMINATE: the kill fell between
    // its start and outcome commits); `step_in` checks the model's side of each.
    let kill = Cfg {
        kill_in_flight_pct: 100,
        ..cfg
    };
    let op = partial("complete-then-exit", false);
    assert_eq!(s.predict(0, 0, &op), Ok(()));
    s.step_in(0, &mut Rng::new(1), 0, op, &kill)
        .unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    assert_eq!(s.stats.kills_external, 1);
    if s.sp[0].model.pack(p0).blocked_partial == Some(2) {
        run(
            &mut s,
            0,
            0,
            partial("complete-then-exit", false),
            Err(Conflict),
        );
        run(&mut s, 0, 0, partial("complete-then-exit", true), Ok(()));
    }
    run(&mut s, 0, 0, Op::Qualify { pack: p0, g: 2 }, Ok(()));
    run(&mut s, 0, 0, Op::Promote { pack: p0, g: 2 }, Ok(()));
    s.kill_and_restart().unwrap();
    s.compare().unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    s.finish().unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    println!("{}", s.trace);
}

/// Seeded randomized schedules in two Namespaces with the full model: authority (root
/// revocation and regrant, also during live executions), policy, host and partial-fixture
/// verifications, claims, quarantine, dependencies and Baseline contexts; request replays;
/// concurrent bursts (linearizability); kills between steps and in flight, including during
/// external verifications. Real-time durations are reported, never used by the model.
#[test]
fn daemon_full_model_randomized_with_bursts_and_kills() {
    let cfg = Cfg {
        actors: 3,
        steps: 50,
        max_packs: 3,
        kill_between_pct: 4,
        kill_in_flight_pct: 10,
        burst_pct: 12,
    };
    let mut totals = Stats::default();
    for seed in seeds(3) {
        let mut s = DaemonSim::build(cfg.actors, 2, true);
        match s.run(seed, &cfg) {
            Ok(st) => {
                println!("seed {seed:#x}: {st:?}");
                totals.add(&st);
                if std::env::var("AEVC_DAEMON_SIM_SEED").is_ok() {
                    println!("{}", s.trace);
                }
            }
            Err(e) => {
                let path = sim::persist_failure("daemon-full", seed, &e, &s.trace);
                panic!("seed {seed:#x} failed: {e}\ntrace: {}", path.display());
            }
        }
    }
    println!("daemon full model (real time): {totals:?}");
    assert!(totals.accepted > 0 && totals.rejected > 0, "both outcomes");
    assert!(
        totals.bursts > 0 && totals.kills_in_flight > 0,
        "bursts and kills exercised"
    );
}
