//! The label choice commitment is the job id the API recomputes: keccak256 of the domain, the 32 nonce bytes and the
//! canonical text. The vectors are the shared literal digests in tests/fixtures/label-choice-vectors.json, the same file
//! the API pins.

use aseryx_enclave_harness::consent::Bytes32;
use aseryx_enclave_harness::label_choice::{DOMAIN, LabelChoice, MAX_TEXT_BYTES};
use serde::Deserialize;
use serde_json::json;

fn nonce() -> Bytes32 {
    Bytes32([0x5a; 32])
}

fn column(name: &str) -> LabelChoice {
    LabelChoice::Column {
        column: name.to_owned(),
    }
}

#[derive(Deserialize)]
struct Vectors {
    domain: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    nonce: Bytes32,
    text: String,
    #[serde(rename = "jobId")]
    job_id: Bytes32,
}

fn choice_of(text: &str) -> LabelChoice {
    match text.strip_prefix("column:") {
        Some(name) => column(name),
        None if text == "detect" => LabelChoice::Detect,
        None if text == "none" => LabelChoice::None,
        None => panic!("{text}"),
    }
}

/// The literal digests the API's test pins too (`label-choice-vectors.json` is the same file in both repositories), so
/// a change to either side fails in both.
#[test]
fn every_shared_vector_commits_to_its_literal_digest() {
    let file = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/label-choice-vectors.json"),
    )
    .expect("vectors");
    let vectors: Vectors = serde_json::from_str(&file).expect("parse");
    assert_eq!(vectors.domain, DOMAIN);
    assert_eq!(vectors.vectors.len(), 12);
    for v in vectors.vectors {
        let choice = choice_of(&v.text);
        assert_eq!(choice.text(), v.text);
        assert_eq!(choice.commitment(&v.nonce), Some(v.job_id), "{}", v.text);
    }
}

#[test]
fn a_column_with_no_name_does_not_commit() {
    assert_eq!(column("").commitment(&nonce()), None);
}

#[test]
fn the_text_is_detect_none_or_column_and_its_name() {
    assert_eq!(LabelChoice::Detect.text(), "detect");
    assert_eq!(LabelChoice::None.text(), "none");
    assert_eq!(column("region").text(), "column:region");
}

#[test]
fn a_text_of_256_bytes_commits_and_a_longer_one_does_not() {
    // "column:" is 7 bytes, so a 249-byte name makes the 256-byte text
    assert!(
        column(&"a".repeat(MAX_TEXT_BYTES - 7))
            .commitment(&nonce())
            .is_some()
    );
    assert!(
        column(&"a".repeat(MAX_TEXT_BYTES - 6))
            .commitment(&nonce())
            .is_none()
    );
}

#[test]
fn the_choice_parses_from_the_api_shapes_and_refuses_the_rest() {
    let parse = |value: serde_json::Value| serde_json::from_value::<LabelChoice>(value);
    assert_eq!(
        parse(json!({"mode": "detect"})).expect("detect"),
        LabelChoice::Detect
    );
    assert_eq!(
        parse(json!({"mode": "none"})).expect("none"),
        LabelChoice::None
    );
    assert_eq!(
        parse(json!({"mode": "column", "column": "region"})).expect("column"),
        column("region")
    );
    for refused in [
        json!({"mode": "other"}),
        json!({"mode": "column"}),
        json!({"mode": "column", "column": 5}),
        json!({"mode": "column", "column": "a", "extra": 1}),
        json!({"mode": "detect", "column": "region"}),
        json!({"mode": "none", "extra": 1}),
        json!("detect"),
        json!({}),
    ] {
        assert!(parse(refused.clone()).is_err(), "{refused}");
    }
}
