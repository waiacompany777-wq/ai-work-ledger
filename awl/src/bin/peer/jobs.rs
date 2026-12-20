use super::{checkpoint::Guard, data, vault};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::thread::{Builder, JoinHandle};
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Verified,
    Failed,
    Timeout,
}

impl Outcome {
    fn after_check(valid: bool, elapsed: Duration, timeout: Duration) -> Self {
        if !valid {
            Self::Failed
        } else if elapsed >= timeout {
            Self::Timeout
        } else {
            Self::Verified
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Timeout => "timeout",
        }
    }
}

fn verify(
    snapshot: &Value,
    guard: &Guard,
    now: u64,
    started: Instant,
    timeout: Duration,
) -> Outcome {
    if started.elapsed() >= timeout {
        return Outcome::Timeout;
    }

    let valid = vault::validate(snapshot, now).is_ok();
    let result = Outcome::after_check(valid, started.elapsed(), timeout);
    if result != Outcome::Verified {
        return result;
    }

    let reference = guard.recheck(snapshot, now);
    Outcome::after_check(!reference.blocked(), started.elapsed(), timeout)
}

fn request_timeout(req: &Value) -> Result<Duration> {
    let millis = match req.get("timeout_ms") {
        Some(value) => {
            data::fields(req, &["op", "timeout_ms"])?;
            value.as_u64().context("invalid verification timeout")?
        }
        None => {
            data::fields(req, &["op"])?;
            DEFAULT_TIMEOUT_MS
        }
    };
    ensure!(
        millis <= DEFAULT_TIMEOUT_MS,
        "verification timeout exceeds limit"
    );
    Ok(Duration::from_millis(millis))
}

#[derive(Default)]
pub(crate) struct Jobs {
    guard: Guard,
    running: Option<(u64, JoinHandle<Outcome>)>,
    finished: Option<(u64, Outcome)>,
    failed_generation: Option<u64>,
}

impl Jobs {
    pub(crate) fn new(guard: Guard) -> Self {
        Self {
            guard,
            running: None,
            finished: None,
            failed_generation: None,
        }
    }

    fn blocked(&self, generation: u64) -> bool {
        self.guard.reference().blocked() || self.failed_generation == Some(generation)
    }

    fn finish(&mut self, generation: u64) {
        let Some((active, worker)) = self.running.take() else {
            return;
        };

        let outcome = worker.join().unwrap_or(Outcome::Failed);
        self.finished = Some((active, outcome));

        // A result describes exactly the snapshot given to its worker.
        if active != generation {
            return;
        }

        match outcome {
            Outcome::Failed => self.failed_generation = Some(active),
            Outcome::Verified => {
                if !self.guard.reference().blocked() && self.failed_generation == Some(active) {
                    self.failed_generation = None;
                }
            }
            // An expired check supplies no evidence in either direction.
            Outcome::Timeout => {}
        }
    }

    fn poll(&mut self, generation: u64) {
        if self
            .running
            .as_ref()
            .is_some_and(|(_, worker)| worker.is_finished())
        {
            self.finish(generation);
        }
    }

    pub(crate) fn barrier(&mut self, generation: u64) -> bool {
        self.finish(generation);
        self.blocked(generation)
    }

    pub(crate) fn denies(&mut self, op: &str, generation: u64) -> bool {
        matches!(
            op,
            "record" | "submit" | "mine" | "block" | "resolve" | "verify"
        ) && self.barrier(generation)
    }

    pub(crate) fn observation(&mut self, generation: u64) -> Value {
        self.poll(generation);
        json!({
            "blocked": self.blocked(generation),
            "reference": self.guard.reference().label()
        })
    }

    pub(crate) fn request(
        &mut self,
        req: &Value,
        current: &Value,
        generation: u64,
        now: u64,
    ) -> Result<Value> {
        let timeout = match req.get("op").and_then(Value::as_str) {
            Some("verify_start") => Some(request_timeout(req)?),
            Some("verify_status") => {
                data::fields(req, &["op"])?;
                None
            }
            _ => bail!("unknown verification operation"),
        };

        // Harvest before replacing a completed job, even on an explicit retry.
        self.poll(generation);

        if let Some(timeout) = timeout {
            if let Some((active, _)) = &self.running {
                return Ok(json!({"started": false, "generation": active}));
            }

            // Snapshot copying and thread startup consume the same budget.
            let started = Instant::now();
            let snapshot = current.clone();
            let guard = self.guard.clone();
            let worker = Builder::new()
                .spawn(move || verify(&snapshot, &guard, now, started, timeout))
                .context("could not start verifier")?;
            self.running = Some((generation, worker));
            self.finished = None;
            return Ok(json!({"started": true, "generation": generation}));
        }

        let (job_generation, state) = match (&self.running, self.finished) {
            (Some((active, _)), _) => (*active, "running"),
            (None, Some((completed, outcome))) => (completed, outcome.label()),
            (None, None) => return Ok(json!({"state": "idle", "generation": null})),
        };

        let state = if job_generation == generation {
            state
        } else {
            "stale"
        };
        Ok(json!({"state": state, "generation": job_generation}))
    }
}

impl Drop for Jobs {
    fn drop(&mut self) {
        if let Some((_, worker)) = self.running.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::checkpoint;
    use super::*;
    use awl::wire;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::mpsc;

    const WAIT: Duration = Duration::from_secs(10);
    const NOW: u64 = 1_900_000_000;

    fn inject(jobs: &mut Jobs, generation: u64, outcome: Outcome) -> Result<()> {
        assert!(jobs.running.is_none());
        jobs.running = Some((generation, Builder::new().spawn(move || outcome)?));
        jobs.finished = None;
        Ok(())
    }

    fn wait_until_finished(jobs: &Jobs) {
        let (_, worker) = jobs.running.as_ref().expect("missing verifier");
        let started = Instant::now();
        while !worker.is_finished() {
            assert!(started.elapsed() < WAIT, "verifier did not finish");
            std::thread::yield_now();
        }
    }

    fn status(jobs: &mut Jobs, generation: u64) -> Result<Value> {
        jobs.request(
            &json!({"op": "verify_status"}),
            &Value::Null,
            generation,
            NOW,
        )
    }

    fn fixture() -> Result<Value> {
        let mut ledger = wire::parse(include_bytes!(
            "../../../../fixtures-checkpoint/ledger.json"
        ))?;
        let fields = ledger.as_object_mut().context("invalid fixture ledger")?;
        fields.remove("format");
        fields.remove("version");

        let blocks = include_bytes!("../../../../fixtures-checkpoint/blocks.jsonl")
            .split_inclusive(|&byte| byte == b'\n')
            .take(33)
            .map(wire::parse)
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(blocks.len(), 33);

        let history = json!({"ledger": ledger, "blocks": blocks});
        let pins = data::pins(&data::head(&history, NOW)?);
        let doc = json!({
            "v": 1,
            "history": history,
            "pending": [],
            "pins": pins
        });
        vault::validate(&doc, NOW)?;
        Ok(doc)
    }

    fn fixture_guard(doc: &Value, reference: &Value, name: &str) -> Result<Guard> {
        let path = std::env::temp_dir().join(format!(
            "awl-peer-jobs-reference-{}-{name}.json",
            std::process::id()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let result = (|| -> Result<Guard> {
            file.write_all(&wire::canonical(reference))?;
            drop(file);
            Guard::load(Some(&path), doc, NOW)
        })();
        fs::remove_file(&path)?;
        result
    }

    #[test]
    fn idle_and_strict_requests() -> Result<()> {
        let mut jobs = Jobs::default();
        let doc = json!({});
        for req in [
            json!({}),
            json!({"op": "verify"}),
            json!({"op": "verify_start", "generation": 1}),
            json!({"op": "verify_status", "name": "verify"}),
            json!({"op": "verify_status", "timeout_ms": 0}),
            json!({"op": "verify_start", "timeout_ms": null}),
            json!({"op": "verify_start", "timeout_ms": -1}),
            json!({"op": "verify_start", "timeout_ms": 1.5}),
            json!({"op": "verify_start", "timeout_ms": "1"}),
            json!({"op": "verify_start", "timeout_ms": true}),
            json!({"op": "verify_start", "timeout_ms": 60_001}),
            json!({"op": "verify_start", "timeout_ms": 1, "extra": 0}),
            json!({"op": null}),
        ] {
            assert!(jobs.request(&req, &doc, 1, 10).is_err());
        }

        assert_eq!(
            request_timeout(&json!({"op": "verify_start"}))?,
            Duration::from_secs(60)
        );
        assert_eq!(
            request_timeout(&json!({"op": "verify_start", "timeout_ms": 60_000}))?,
            Duration::from_secs(60)
        );
        assert_eq!(
            status(&mut jobs, 1)?,
            json!({"state": "idle", "generation": null})
        );
        assert_eq!(
            jobs.observation(1),
            json!({"blocked": false, "reference": "none"})
        );
        Ok(())
    }

    #[test]
    fn busy_and_stale_before_and_after_success() -> Result<()> {
        let mut jobs = Jobs::default();
        // Declare the sender after Jobs so unwinding releases the gate first.
        let (release, gate) = mpsc::channel::<()>();
        let worker = Builder::new().spawn(move || {
            if gate.recv_timeout(WAIT).is_ok() {
                Outcome::Verified
            } else {
                Outcome::Failed
            }
        })?;
        jobs.running = Some((7, worker));

        assert_eq!(
            status(&mut jobs, 7)?,
            json!({"state": "running", "generation": 7})
        );
        assert_eq!(
            jobs.request(&json!({"op": "verify_start"}), &json!({}), 8, 11)?,
            json!({"started": false, "generation": 7})
        );
        assert_eq!(
            status(&mut jobs, 8)?,
            json!({"state": "stale", "generation": 7})
        );
        assert_eq!(
            jobs.observation(8),
            json!({"blocked": false, "reference": "none"})
        );
        assert!(jobs.running.is_some());

        release.send(())?;
        drop(release);
        assert!(!jobs.barrier(7));
        assert_eq!(
            status(&mut jobs, 7)?,
            json!({"state": "verified", "generation": 7})
        );
        assert_eq!(
            status(&mut jobs, 8)?,
            json!({"state": "stale", "generation": 7})
        );
        Ok(())
    }

    #[test]
    fn invalid_snapshot_fails_and_allows_explicit_restart() -> Result<()> {
        let mut jobs = Jobs::default();
        let doc = json!({"v": 0});
        let start = json!({"op": "verify_start"});

        assert_eq!(
            jobs.request(&start, &doc, 3, 10)?,
            json!({"started": true, "generation": 3})
        );
        assert!(jobs.barrier(3));
        assert_eq!(
            status(&mut jobs, 3)?,
            json!({"state": "failed", "generation": 3})
        );
        assert_eq!(
            status(&mut jobs, 4)?,
            json!({"state": "stale", "generation": 3})
        );
        assert!(!jobs.denies("verify_start", 3));
        assert_eq!(
            jobs.request(&start, &doc, 3, 12)?,
            json!({"started": true, "generation": 3})
        );
        assert!(jobs.denies("submit", 3));
        assert_eq!(
            status(&mut jobs, 3)?,
            json!({"state": "failed", "generation": 3})
        );
        assert_eq!(doc, json!({"v": 0}));
        Ok(())
    }

    #[test]
    fn deadline_is_inclusive_and_failure_wins() {
        let budget = Duration::from_millis(10);
        let early = Duration::from_millis(9);
        let late = Duration::from_millis(11);
        assert_eq!(Outcome::after_check(true, early, budget), Outcome::Verified);
        assert_eq!(Outcome::after_check(true, budget, budget), Outcome::Timeout);
        assert_eq!(Outcome::after_check(true, late, budget), Outcome::Timeout);
        assert_eq!(Outcome::after_check(false, late, budget), Outcome::Failed);
        assert_eq!(Outcome::after_check(false, early, budget), Outcome::Failed);
    }

    #[test]
    fn zero_timeout_is_unknown_and_does_not_block_healthy_session() -> Result<()> {
        let mut jobs = Jobs::default();
        let req = json!({"op": "verify_start", "timeout_ms": 0});
        assert_eq!(
            jobs.request(&req, &json!({"v": 0}), 2, NOW)?,
            json!({"started": true, "generation": 2})
        );
        assert!(!jobs.denies("mine", 2));
        assert_eq!(
            status(&mut jobs, 2)?,
            json!({"state": "timeout", "generation": 2})
        );
        assert_eq!(
            status(&mut jobs, 3)?,
            json!({"state": "stale", "generation": 2})
        );
        assert_eq!(
            jobs.observation(2),
            json!({"blocked": false, "reference": "none"})
        );
        Ok(())
    }

    #[test]
    fn completed_failure_is_harvested_before_timeout_retry() -> Result<()> {
        let mut jobs = Jobs::default();
        inject(&mut jobs, 5, Outcome::Failed)?;
        wait_until_finished(&jobs);

        let retry = json!({"op": "verify_start", "timeout_ms": 0});
        assert_eq!(
            jobs.request(&retry, &json!({}), 5, NOW)?,
            json!({"started": true, "generation": 5})
        );
        assert!(jobs.denies("record", 5));
        assert_eq!(
            status(&mut jobs, 5)?,
            json!({"state": "timeout", "generation": 5})
        );
        assert_eq!(
            jobs.observation(5),
            json!({"blocked": true, "reference": "none"})
        );
        Ok(())
    }

    #[test]
    fn matched_reference_failure_timeout_and_verified_are_sticky_until_success() -> Result<()> {
        let doc = fixture()?;
        let reference = checkpoint::export(&doc, 32, NOW)?;
        let guard = fixture_guard(&doc, &reference, "matched")?;
        let mut jobs = Jobs::new(guard);
        assert_eq!(
            jobs.observation(9),
            json!({"blocked": false, "reference": "matched"})
        );

        for (outcome, blocked) in [
            (Outcome::Failed, true),
            (Outcome::Timeout, true),
            (Outcome::Verified, false),
        ] {
            inject(&mut jobs, 9, outcome)?;
            assert_eq!(jobs.denies("submit", 9), blocked);
            assert_eq!(
                jobs.observation(9),
                json!({"blocked": blocked, "reference": "matched"})
            );
            assert_eq!(
                status(&mut jobs, 9)?,
                json!({"state": outcome.label(), "generation": 9})
            );
        }

        // Exercise the actual replay and checkpoint recheck as well.
        inject(&mut jobs, 9, Outcome::Failed)?;
        assert!(jobs.barrier(9));
        assert_eq!(
            jobs.request(&json!({"op": "verify_start"}), &doc, 9, NOW)?,
            json!({"started": true, "generation": 9})
        );
        assert!(!jobs.denies("verify", 9));
        assert_eq!(
            status(&mut jobs, 9)?,
            json!({"state": "verified", "generation": 9})
        );
        assert_eq!(
            jobs.observation(9),
            json!({"blocked": false, "reference": "matched"})
        );
        Ok(())
    }

    #[test]
    fn static_reference_failure_cannot_be_cleared() -> Result<()> {
        let doc = fixture()?;
        let mut reference = checkpoint::export(&doc, 32, NOW)?;
        let mut digest = reference["state_sha256"]
            .as_str()
            .context("missing checkpoint digest")?
            .to_owned();
        let replacement = if digest.starts_with('0') { "1" } else { "0" };
        digest.replace_range(..1, replacement);
        reference["state_sha256"] = json!(digest);

        let guard = fixture_guard(&doc, &reference, "mismatch")?;
        let mut jobs = Jobs::new(guard);
        let expected = json!({"blocked": true, "reference": "digest_mismatch"});
        assert_eq!(jobs.observation(1), expected);

        for outcome in [Outcome::Timeout, Outcome::Verified] {
            inject(&mut jobs, 1, outcome)?;
            assert!(jobs.denies("mine", 1));
            assert_eq!(jobs.observation(1), expected);
        }

        assert_eq!(
            jobs.request(&json!({"op": "verify_start"}), &doc, 1, NOW)?,
            json!({"started": true, "generation": 1})
        );
        assert!(jobs.denies("verify", 1));
        assert_eq!(
            status(&mut jobs, 1)?,
            json!({"state": "failed", "generation": 1})
        );
        assert_eq!(jobs.observation(1), expected);
        Ok(())
    }

    #[test]
    fn stale_completions_neither_set_nor_clear_current_failure() -> Result<()> {
        for outcome in [Outcome::Failed, Outcome::Timeout, Outcome::Verified] {
            let mut jobs = Jobs::default();
            inject(&mut jobs, 7, outcome)?;
            assert!(!jobs.denies("record", 8));
            assert_eq!(
                status(&mut jobs, 8)?,
                json!({"state": "stale", "generation": 7})
            );
            assert_eq!(
                jobs.observation(8),
                json!({"blocked": false, "reference": "none"})
            );

            inject(&mut jobs, 8, Outcome::Failed)?;
            assert!(jobs.denies("record", 8));
            inject(&mut jobs, 7, outcome)?;
            assert!(jobs.denies("record", 8));
            assert_eq!(
                status(&mut jobs, 8)?,
                json!({"state": "stale", "generation": 7})
            );
            assert_eq!(
                jobs.observation(8),
                json!({"blocked": true, "reference": "none"})
            );
        }
        Ok(())
    }

    #[test]
    fn verifier_panic_is_failed_and_generation_scoped() -> Result<()> {
        for current in [4, 5] {
            let mut jobs = Jobs::default();
            let worker = Builder::new().spawn(|| -> Outcome {
                panic!("synthetic verifier failure");
            })?;
            jobs.running = Some((4, worker));

            assert_eq!(jobs.denies("block", current), current == 4);
            let expected = if current == 4 { "failed" } else { "stale" };
            assert_eq!(
                status(&mut jobs, current)?,
                json!({"state": expected, "generation": 4})
            );
            assert_eq!(
                jobs.observation(current),
                json!({"blocked": current == 4, "reference": "none"})
            );
        }
        Ok(())
    }

    #[test]
    fn observation_harvests_completed_failure() -> Result<()> {
        let mut jobs = Jobs::default();
        inject(&mut jobs, 6, Outcome::Failed)?;
        wait_until_finished(&jobs);
        assert_eq!(
            jobs.observation(6),
            json!({"blocked": true, "reference": "none"})
        );
        assert!(jobs.running.is_none());
        assert_eq!(
            status(&mut jobs, 6)?,
            json!({"state": "failed", "generation": 6})
        );
        Ok(())
    }

    #[test]
    fn fresh_failure_prevents_dispatch_and_save_for_every_guarded_operation() -> Result<()> {
        for op in ["record", "submit", "mine", "block", "resolve", "verify"] {
            let mut jobs = Jobs::default();
            let mut generation = 12_u64;
            let path = std::env::temp_dir().join(format!(
                "awl-peer-jobs-denied-{}-{op}.json",
                std::process::id()
            ));
            assert!(!path.try_exists()?);

            inject(&mut jobs, generation, Outcome::Failed)?;
            if !jobs.denies(op, generation) {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?;
                let written = file.write_all(b"{}");
                drop(file);
                fs::remove_file(&path)?;
                written?;
                generation += 1;
            }

            assert_eq!(generation, 12, "dispatch escaped the barrier for {op}");
            assert!(!path.try_exists()?);
            assert!(jobs.running.is_none());
            assert_eq!(
                status(&mut jobs, generation)?,
                json!({"state": "failed", "generation": 12})
            );
            assert!(jobs.denies(op, generation));
        }
        Ok(())
    }

    #[test]
    fn reads_and_retries_remain_available_while_blocked() -> Result<()> {
        let mut jobs = Jobs::default();
        inject(&mut jobs, 11, Outcome::Failed)?;
        assert!(jobs.denies("submit", 11));

        for op in [
            "peer",
            "stop",
            "head",
            "status",
            "headers",
            "chain",
            "account",
            "reputation",
            "notice",
            "snapshot",
            "snapshot_page",
            "inbox",
            "quarantine",
            "capacity",
            "checkpoint",
            "verification",
            "verify_start",
            "verify_status",
            "unknown",
        ] {
            assert!(!jobs.denies(op, 11), "unexpected denial for {op}");
        }
        assert_eq!(
            jobs.observation(11),
            json!({"blocked": true, "reference": "none"})
        );
        Ok(())
    }

    #[test]
    fn unguarded_operations_do_not_wait_for_worker() -> Result<()> {
        let mut jobs = Jobs::default();
        let (release, gate) = mpsc::channel::<()>();
        let worker = Builder::new().spawn(move || {
            if gate.recv_timeout(WAIT).is_ok() {
                Outcome::Verified
            } else {
                Outcome::Failed
            }
        })?;
        jobs.running = Some((1, worker));

        for op in ["status", "capacity", "verification", "verify_start", "stop"] {
            assert!(!jobs.denies(op, 1));
            assert!(jobs.running.is_some());
        }

        release.send(())?;
        drop(release);
        assert!(!jobs.barrier(1));
        assert_eq!(
            status(&mut jobs, 1)?,
            json!({"state": "verified", "generation": 1})
        );
        Ok(())
    }

    #[test]
    fn drop_joins_outstanding_worker() -> Result<()> {
        let mut jobs = Jobs::default();
        let (release, gate) = mpsc::channel::<()>();
        let (done, completed) = mpsc::channel::<()>();
        let worker = Builder::new().spawn(move || {
            if gate.recv_timeout(WAIT).is_ok() && done.send(()).is_ok() {
                Outcome::Verified
            } else {
                Outcome::Failed
            }
        })?;
        jobs.running = Some((1, worker));

        release.send(())?;
        drop(release);
        drop(jobs);
        completed.try_recv()?;
        Ok(())
    }
}
