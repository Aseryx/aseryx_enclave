//! Running one job from claim to signed result.
//!
//! The steps, each with the code the workload reports if it fails: claim a job with two attestations; fetch the job's
//! inputs from the API; check the consent against the chain registry; have the decrypt action release the dataset key to
//! this attested workload; fetch and cache the encrypted chunks; run the engine over them, checking the plaintext hash on
//! every pass; prove; sign; post. Nothing but the signed result leaves the workload.

use crate::attest::Attestor;
use crate::chain::ChainReader;
use crate::check::parse_check;
use crate::claim::{Claimed, JobSource, claim_job};
use crate::consent::{AppraisalJob, Bytes32, Domain, ThresholdJob, Uint256};
use crate::engine::{NativeEngine, Run, Target};
use crate::error_code::ErrorCode;
use crate::label::{open_label, seal_label};
use crate::label_choice::LabelChoice;
use crate::lit::{KeyReleaser, open_attested_response};
use crate::manifest::Manifest;
use crate::metrics::{Recorder, Stage};
use crate::pipeline::{PipelineError, run_passes_many_recorded, run_passes_recorded};
use crate::result::{
    JobFacts, Proof, appraisal_result, classify_count, error_result, sign_result, threshold_answer,
    threshold_refusal,
};
use crate::store::{CipherCache, Fetcher, MAX_MANIFEST_BYTES, StoreError, UrlFetcher, chunk_limit};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

mod dispute;
pub use dispute::{DisputeCheck, DisputeFitness, DisputeInputs, DisputeType, Evidence};

/// The kinds of job over a dataset this workload runs. A dispute is [`Job::Dispute`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    /// Appraise a dataset and prove the appraisal.
    Appraisal,
    /// Answer threshold checks over a dataset.
    Threshold,
}

/// One threshold check to answer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckSpec {
    /// The check's hash, as the consent names it.
    pub check_hash: Bytes32,
    /// The check as the engine reads it: `{"conditions":[...],"allowed_failure_permille":n}`.
    pub check_json: String,
    /// The number of conditions, which picks the threshold circuit.
    pub conditions: u32,
    /// The share of rows allowed to fail, in permille.
    pub allowed_failure_permille: u32,
}

/// What the API's `job` action returns.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobInputs {
    /// The kind of job.
    pub kind: JobKind,
    /// The typed consent the owner signed.
    pub consent: Value,
    /// The owner's signature over the consent.
    pub consent_signature: String,
    /// The Digital Key token id.
    pub token_id: String,
    /// The dataset's registry id.
    pub dataset: String,
    /// The manifest's content identifier.
    pub manifest_cid: String,
    /// The appraisal family.
    pub family: String,
    /// Threshold jobs: the checks, in the consent's order.
    #[serde(default)]
    pub checks: Vec<CheckSpec>,
    /// Threshold jobs: the data label's envelope under the dataset key.
    #[serde(default)]
    pub encrypted_label: Option<String>,
    /// Appraisal jobs: the owner's label choice, which the consent's job id commits to with `label_nonce`.
    #[serde(default)]
    pub label_choice: Option<LabelChoice>,
    /// Appraisal jobs: the 32 random bytes the job id commits to the label choice with.
    #[serde(default)]
    pub label_nonce: Option<Bytes32>,
}

/// What the API's `job` action returns: the inputs of a dataset job, or of a dispute.
#[derive(Debug, Clone, PartialEq)]
pub enum Job {
    /// An appraisal or a threshold job over a registered dataset.
    Data(Box<JobInputs>),
    /// A check of a buyer's evidence.
    Dispute(Box<DisputeInputs>),
}

impl<'de> Deserialize<'de> for Job {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let parsed = if value["kind"] == "dispute" {
            serde_json::from_value(value).map(|inputs| Self::Dispute(Box::new(inputs)))
        } else {
            serde_json::from_value(value).map(|inputs| Self::Data(Box::new(inputs)))
        };
        parsed.map_err(serde::de::Error::custom)
    }
}

/// Why the API could not be asked or did not answer.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
#[error("the API did not answer")]
pub struct ApiError;

/// The API's `attested-appraisal` function, after a job is claimed.
pub trait JobApi {
    /// The inputs of the claimed job, authenticated by token 2.
    ///
    /// # Errors
    ///
    /// [`ApiError`] if the API refuses or does not answer.
    fn job(&self, token: &str, runtime_data: &str) -> Result<Job, ApiError>;

    /// Posts a result body (`action`, `token` and `runtimeData` are added by the caller).
    ///
    /// # Errors
    ///
    /// [`ApiError`] if the API refuses or does not answer.
    fn post_result(&self, body: &Value) -> Result<(), ApiError>;
}

/// Why a proof could not be made.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
#[error("the proof could not be made")]
pub struct ProveError;

/// Makes Groth16 proofs of the engine's witnesses with the pinned circuit artifacts.
pub trait Prover {
    /// The proof of `witness_json` for the circuit named `circuit`.
    ///
    /// # Errors
    ///
    /// [`ProveError`] if the circuit is unknown or the proof cannot be made.
    fn prove(&self, circuit: &str, witness_json: &str) -> Result<Proof, ProveError>;
}

/// Everything a job needs from the outside.
pub struct Services<'a> {
    /// Obtains attestation tokens.
    pub attestor: &'a dyn Attestor,
    /// Claims a job.
    pub source: &'a dyn JobSource,
    /// Fetches the job's inputs and posts its result.
    pub api: &'a dyn JobApi,
    /// Runs the decrypt action.
    pub releaser: &'a dyn KeyReleaser,
    /// Reads the dataset registry.
    pub chain: &'a dyn ChainReader,
    /// Fetches the manifest and the chunks.
    pub fetcher: &'a dyn Fetcher,
    /// Fetches a dispute's evidence from the signed URLs the API gives.
    pub evidence: &'a dyn UrlFetcher,
    /// Holds the ciphertext chunks.
    pub cache: &'a CipherCache,
    /// The appraisal engine.
    pub engine: &'a NativeEngine,
    /// Makes proofs.
    pub prover: &'a dyn Prover,
    /// The SHA-256 of the engine library that runs, as the pin has it.
    pub engine_library_sha256: Bytes32,
    /// The chain and contract the consents are signed for.
    pub domain: Domain,
    /// The memory the container can see, in gigabytes.
    pub memory_gb: u32,
    /// How many chunks to fetch at once.
    pub parallel_fetches: usize,
    /// The name of the appraisal circuit, for example `tabular_appraisal_r10`.
    pub appraisal_circuit: &'a str,
    /// Collects what the job costs, for the metrics posted with its result.
    pub metrics: &'a Recorder,
}

fn read<T>(outcome: Result<T, impl std::fmt::Debug>, code: ErrorCode) -> Result<T, ErrorCode> {
    outcome.map_err(|_| code)
}

/// A job's typed consent and the facts every result repeats.
struct Verified {
    digest: Bytes32,
    facts: JobFacts,
    manifest: Manifest,
    label_hash: Option<String>,
    /// An appraisal job's label choice, which its job id commits to; detection for a threshold job.
    label_choice: LabelChoice,
}

/// The checks the API listed are the checks the owner signed, in the owner's order: each check's text hashes to the
/// hash in the consent, and the counts the API gives with it are the check's own.
fn check_specs(inputs: &JobInputs, signed: &[Bytes32]) -> Result<(), ErrorCode> {
    if inputs.checks.len() != signed.len() {
        return Err(ErrorCode::KeyDenied);
    }
    for (spec, hash) in inputs.checks.iter().zip(signed) {
        let parsed = read(parse_check(&spec.check_json), ErrorCode::KeyDenied)?;
        let same_check = parsed.hash == *hash && spec.check_hash == *hash;
        if !same_check
            || parsed.conditions != spec.conditions
            || parsed.allowed_failure_permille != spec.allowed_failure_permille
        {
            return Err(ErrorCode::KeyDenied);
        }
    }
    Ok(())
}

/// Parses the consent for the job's kind and checks it against the claim, the request and the registry.
fn verify_consent(
    services: &Services<'_>,
    claimed: &Claimed,
    inputs: &JobInputs,
) -> Result<Verified, ErrorCode> {
    let (
        digest,
        token_id,
        dataset,
        plaintext_hash,
        manifest_cid,
        family,
        rules_version,
        workload,
        job_id,
        label_hash,
        checks,
    ) = match inputs.kind {
        JobKind::Appraisal => {
            let c: AppraisalJob = read(
                serde_json::from_value(inputs.consent.clone()),
                ErrorCode::KeyDenied,
            )?;
            (
                c.digest(services.domain),
                c.token_id,
                c.dataset,
                c.plaintext_hash,
                c.manifest_cid,
                c.family,
                c.rules_version,
                c.workload_identity,
                c.job_id,
                None,
                Vec::new(),
            )
        }
        JobKind::Threshold => {
            let c: ThresholdJob = read(
                serde_json::from_value(inputs.consent.clone()),
                ErrorCode::KeyDenied,
            )?;
            let hashes = c.check_hashes.as_slice().to_vec();
            (
                c.digest(services.domain),
                c.token_id,
                c.dataset,
                c.plaintext_hash,
                c.manifest_cid,
                c.family,
                c.rules_version,
                c.workload_identity,
                c.job_id,
                Some(c.label_hash.to_decimal()),
                hashes,
            )
        }
    };
    if job_id != claimed.job_id
        || token_id.to_decimal() != inputs.token_id
        || dataset.as_str() != inputs.dataset
        || manifest_cid.as_str() != inputs.manifest_cid
        || family.as_str() != inputs.family
    {
        return Err(ErrorCode::KeyDenied);
    }
    if inputs.kind == JobKind::Threshold {
        check_specs(inputs, &checks)?;
    }
    let label_choice = committed_choice(inputs, &job_id)?;
    let record = read(
        services.chain.get_dataset(&token_id, dataset.as_str()),
        ErrorCode::FetchFailed,
    )?;
    if record.plaintext_hash != plaintext_hash || record.manifest_cid != manifest_cid.as_str() {
        return Err(ErrorCode::HashMismatch);
    }
    let manifest_text = read(
        services
            .fetcher
            .fetch(&record.manifest_cid, MAX_MANIFEST_BYTES),
        ErrorCode::FetchFailed,
    )?;
    let manifest = read(
        Manifest::parse(&String::from_utf8_lossy(&manifest_text)),
        ErrorCode::HashMismatch,
    )?;
    if manifest.token_id != inputs.token_id
        || manifest.dataset != inputs.dataset
        || manifest.plaintext_sha256 != record.plaintext_hash.0
    {
        return Err(ErrorCode::HashMismatch);
    }
    let info = read(services.engine.info(), ErrorCode::AppraiseFailed)?;
    let facts = JobFacts {
        job_id,
        workload_identity: workload,
        family: inputs.family.clone(),
        rules_version: rules_version.as_str().to_owned(),
        token_id: inputs.token_id.clone(),
        dataset: inputs.dataset.clone(),
        manifest_cid: record.manifest_cid,
        plaintext_hash: record.plaintext_hash,
        engine_version: info.version,
        engine_library_sha256: services.engine_library_sha256,
    };
    Ok(Verified {
        digest,
        facts,
        manifest,
        label_hash,
        label_choice,
    })
}

/// The label choice the consent's job id commits to. An appraisal job must carry a choice and its nonce, and the job id
/// must be their commitment; a threshold job carries neither and takes the detected label.
fn committed_choice(inputs: &JobInputs, job_id: &Bytes32) -> Result<LabelChoice, ErrorCode> {
    match (inputs.kind, &inputs.label_choice, &inputs.label_nonce) {
        (JobKind::Threshold, None, None) => Ok(LabelChoice::Detect),
        (JobKind::Appraisal, Some(choice), Some(nonce))
            if choice.commitment(nonce).as_ref() == Some(job_id) =>
        {
            Ok(choice.clone())
        }
        _ => Err(ErrorCode::KeyDenied),
    }
}

/// A token for the claimed job's runtime data that the API still accepts. The API refuses a token older than its limit,
/// and a job can run longer than that, so each call after the first asks the sidecar for a new one.
fn fresh_token(services: &Services<'_>, claimed: &Claimed) -> Result<String, ErrorCode> {
    services.metrics.token_refreshed();
    read(
        services.attestor.attest(&claimed.runtime_data),
        ErrorCode::AttestationFailed,
    )
}

/// Has the decrypt action release a key to this workload and opens it: the dataset key (`field` is `sealed`) or a
/// dispute's evidence key (`evidenceSealed`), sealed to the action by the owner or the buyer.
fn release_key(
    services: &Services<'_>,
    claimed: &Claimed,
    field: &str,
    sealed: &Value,
    digest: &Bytes32,
) -> Result<[u8; 32], ErrorCode> {
    services.metrics.time(Stage::Key, || {
        release_key_untimed(services, claimed, field, sealed, digest)
    })
}

fn release_key_untimed(
    services: &Services<'_>,
    claimed: &Claimed,
    field: &str,
    sealed: &Value,
    digest: &Bytes32,
) -> Result<[u8; 32], ErrorCode> {
    // The API builds every other parameter of the action from the job's own record; only the sealed key is the container's.
    let mut request = json!({
        "action": "decrypt",
        "token": fresh_token(services, claimed)?,
        "runtimeData": STANDARD.encode(claimed.runtime_data.to_bytes()),
    });
    request[field] = sealed.clone();
    let sealed = read(services.releaser.release(&request), ErrorCode::KeyDenied)?;
    read(
        open_attested_response(&claimed.response_key, &sealed, digest),
        ErrorCode::KeyDenied,
    )
}

fn prove(services: &Services<'_>, circuit: &str, witness: &str) -> Result<Proof, ErrorCode> {
    let proof = services.metrics.time(Stage::Prove, || {
        read(
            services.prover.prove(circuit, witness),
            ErrorCode::ProveFailed,
        )
    })?;
    services.metrics.proof_made();
    Ok(proof)
}

fn appraise(
    services: &Services<'_>,
    verified: &Verified,
    key: &[u8; 32],
) -> Result<Vec<Value>, ErrorCode> {
    let mut salt = [0u8; 32];
    read(getrandom::fill(&mut salt), ErrorCode::AppraiseFailed)?;
    let mut sample_key = [0u8; 8];
    read(getrandom::fill(&mut sample_key), ErrorCode::AppraiseFailed)?;
    let manifest = &verified.manifest;
    let run: Run = services
        .engine
        .appraisal_with_fitness(
            &manifest.upload_name,
            &manifest.file_type,
            Some(&hex::encode(salt)),
            Some(&verified.facts.manifest_cid),
            match &verified.label_choice {
                LabelChoice::Detect => Target::Detected,
                LabelChoice::None => Target::Declined,
                LabelChoice::Column { column } => Target::Column(column),
            },
            u64::from_be_bytes(sample_key),
        )
        .map_err(|error| PipelineError::Engine(error).code())?;
    let engine_json = run_passes_recorded(
        run,
        manifest,
        key,
        services.cache,
        &verified.facts.plaintext_hash.0,
        services.metrics,
    )
    .map_err(|e| e.code())?;
    let engine: Value = read(
        serde_json::from_str(&engine_json),
        ErrorCode::AppraiseFailed,
    )?;
    let label = read(
        serde_json::to_string(&engine["label"]),
        ErrorCode::AppraiseFailed,
    )?;
    let envelope = read(seal_label(&label, key), ErrorCode::AppraiseFailed)?;
    let proof = prove(
        services,
        services.appraisal_circuit,
        &engine["witness"].to_string(),
    )?;
    let rules_hash = read(services.engine.info(), ErrorCode::AppraiseFailed)?.rules_hash;
    let result = read(
        appraisal_result(
            &verified.facts,
            &rules_hash,
            &engine_json,
            services.appraisal_circuit,
            &proof,
            &envelope,
        ),
        ErrorCode::AppraiseFailed,
    )?;
    Ok(vec![result])
}

fn threshold(
    services: &Services<'_>,
    inputs: &JobInputs,
    verified: &Verified,
    key: &[u8; 32],
) -> Result<Vec<Value>, ErrorCode> {
    let envelope = inputs
        .encrypted_label
        .as_deref()
        .ok_or(ErrorCode::HashMismatch)?;
    let label = read(open_label(envelope, key), ErrorCode::HashMismatch)?;
    let consent_label_hash = verified
        .label_hash
        .as_deref()
        .ok_or(ErrorCode::HashMismatch)?;
    if read(services.engine.label_hash(&label), ErrorCode::HashMismatch)? != consent_label_hash {
        return Err(ErrorCode::HashMismatch);
    }
    let runs = inputs
        .checks
        .iter()
        .map(|spec| services.engine.threshold_count(&label, &spec.check_json))
        .collect::<Result<Vec<_>, _>>();
    let runs = read(runs, ErrorCode::AppraiseFailed)?;
    let counts = run_passes_many_recorded(
        runs,
        &verified.manifest,
        key,
        services.cache,
        &verified.facts.plaintext_hash.0,
        services.metrics,
    )
    .map_err(|e| e.code())?;
    let revision = services.engine.threshold_circuit_revision();
    inputs
        .checks
        .iter()
        .zip(&counts)
        .map(|(spec, count)| {
            threshold_for(
                services,
                verified,
                consent_label_hash,
                spec,
                count,
                revision,
            )
        })
        .collect()
}

fn threshold_for(
    services: &Services<'_>,
    verified: &Verified,
    label_hash: &str,
    spec: &CheckSpec,
    count: &str,
    revision: u32,
) -> Result<Value, ErrorCode> {
    match read(classify_count(count), ErrorCode::AppraiseFailed)? {
        Err(refusal) => Ok(threshold_refusal(
            &verified.facts,
            label_hash,
            &spec.check_hash,
            refusal,
        )),
        Ok((band, passed)) => {
            let check_hash = Uint256(spec.check_hash.0).to_decimal();
            let witness = read(
                services.engine.threshold_witness(
                    count,
                    &check_hash,
                    spec.allowed_failure_permille,
                ),
                ErrorCode::AppraiseFailed,
            )?;
            let circuit = format!("threshold_r{revision}_c{}", spec.conditions);
            let proof = prove(services, &circuit, &witness)?;
            read(
                threshold_answer(
                    &verified.facts,
                    label_hash,
                    &spec.check_hash,
                    band,
                    passed,
                    &circuit,
                    &proof,
                ),
                ErrorCode::AppraiseFailed,
            )
        }
    }
}

/// The results of a job, ready to be signed and posted.
enum Outcome {
    Data(Vec<Value>, JobKind),
    Dispute(Value),
}

/// Everything after the claim, up to the results ready to be signed and posted.
fn execute(services: &Services<'_>, claimed: &Claimed) -> Result<Outcome, ErrorCode> {
    let runtime = STANDARD.encode(claimed.runtime_data.to_bytes());
    match read(
        services
            .metrics
            .time(Stage::Job, || services.api.job(&claimed.token, &runtime)),
        ErrorCode::FetchFailed,
    )? {
        Job::Data(inputs) => execute_data(services, claimed, &inputs)
            .map(|(results, kind)| Outcome::Data(results, kind)),
        Job::Dispute(inputs) => dispute::run(services, claimed, &inputs).map(Outcome::Dispute),
    }
}

/// An appraisal or threshold job, up to the results ready to be signed and posted.
fn execute_data(
    services: &Services<'_>,
    claimed: &Claimed,
    inputs: &JobInputs,
) -> Result<(Vec<Value>, JobKind), ErrorCode> {
    let verified = services
        .metrics
        .time(Stage::Checks, || verify_consent(services, claimed, inputs))?;
    let manifest = &verified.manifest;
    let max_chunk = chunk_limit(manifest.chunk_size);
    match services.cache.ensure_room(manifest.chunks.len(), max_chunk) {
        Ok(()) => {}
        Err(StoreError::NoRoom) => return Err(ErrorCode::TooLarge),
        Err(_) => return Err(ErrorCode::FetchFailed),
    }
    // The ciphertext needs no key: the chunks download while the key is released, and the first pass parses each chunk as
    // it lands.
    let outcome = std::thread::scope(|scope| {
        services.cache.start_fetching(
            scope,
            &manifest.chunks,
            services.fetcher,
            services.parallel_fetches,
            max_chunk,
        );
        let outcome = release_key(
            services,
            claimed,
            "sealed",
            &manifest.key_wrap,
            &verified.digest,
        )
        .and_then(|mut key| {
            let outcome = match inputs.kind {
                JobKind::Appraisal => appraise(services, &verified, &key),
                JobKind::Threshold => threshold(services, inputs, &verified, &key),
            };
            key.fill(0);
            outcome
        });
        services.cache.cancel();
        outcome
    });
    Ok((outcome?, inputs.kind))
}

/// The job's metrics as an object of their own, signed with the result key, added to a posted body. A failure to sign them
/// leaves the body as it is: the result is judged without them.
fn attach_metrics(services: &Services<'_>, claimed: &Claimed, body: &mut Value) {
    let metrics = services.metrics.snapshot(services.cache);
    if let Ok(signature) = sign_result(&metrics, &claimed.result_key) {
        body["metrics"] = metrics;
        body["metricsSignature"] = json!(signature);
    }
}

fn post(services: &Services<'_>, claimed: &Claimed, outcome: &Outcome) -> Result<(), ErrorCode> {
    let (kind, results) = match outcome {
        Outcome::Data(results, kind) => (Some(*kind), results.as_slice()),
        Outcome::Dispute(result) => (None, std::slice::from_ref(result)),
    };
    let runtime = STANDARD.encode(claimed.runtime_data.to_bytes());
    // Signing and the fresh token are the post stage the metrics report; the call that carries them is not in them.
    let (signed, token) = services.metrics.time(Stage::Post, || {
        let signed = results
            .iter()
            .map(|r| {
                sign_result(r, &claimed.result_key)
                    .map(|signature| json!({"result": r, "signature": signature}))
            })
            .collect::<Result<Vec<_>, _>>();
        let signed = read(signed, ErrorCode::UploadFailed)?;
        Ok((signed, fresh_token(services, claimed)?))
    })?;
    let mut body = json!({"action": "result", "token": token, "runtimeData": runtime});
    match kind {
        Some(JobKind::Threshold) => {
            body["kind"] = json!("threshold");
            body["results"] = Value::Array(signed);
        }
        Some(JobKind::Appraisal) | None => {
            body["kind"] = json!(if kind.is_some() {
                "appraisal"
            } else {
                "dispute"
            });
            body["result"] = signed[0]["result"].clone();
            body["signature"] = signed[0]["signature"].clone();
        }
    }
    attach_metrics(services, claimed, &mut body);
    read(services.api.post_result(&body), ErrorCode::UploadFailed)
}

fn post_error(services: &Services<'_>, claimed: &Claimed, code: ErrorCode) {
    let result = error_result(&claimed.job_id, code);
    if let (Ok(signature), Ok(token)) = (
        sign_result(&result, &claimed.result_key),
        fresh_token(services, claimed),
    ) {
        let runtime = STANDARD.encode(claimed.runtime_data.to_bytes());
        let mut body = json!({"action": "result", "token": token, "runtimeData": runtime, "kind": "error", "result": result, "signature": signature});
        attach_metrics(services, claimed, &mut body);
        let _ = services.api.post_result(&body);
    }
}

/// Runs one job: claims it, carries it out and posts the signed result, or the signed error code.
///
/// # Errors
///
/// The [`ErrorCode`] of the first step that failed. When the claim succeeded, that code was also posted as a signed error
/// result, best effort.
pub fn run_job(services: &Services<'_>) -> Result<(), ErrorCode> {
    let claimed = services.metrics.time(Stage::Claim, || {
        claim_job(services.attestor, services.source, services.memory_gb)
    })?;
    let outcome =
        execute(services, &claimed).and_then(|outcome| post(services, &claimed, &outcome));
    if let Err(code) = outcome {
        post_error(services, &claimed, code);
        return Err(code);
    }
    Ok(())
}
