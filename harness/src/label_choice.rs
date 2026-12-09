//! The label choice of an appraisal job: which column both layers take as the target. The owner signs a consent whose job
//! id commits to the choice, so the choice the API relays is the one the owner made.

use serde::Deserialize;
use sha3::{Digest, Keccak256};

use crate::consent::Bytes32;

/// The domain the commitment is hashed under.
pub const DOMAIN: &str = "aseryx-label-choice-v1";

/// The longest canonical choice text, in bytes.
pub const MAX_TEXT_BYTES: usize = 256;

/// What the owner chose to take as the target of an appraisal. It reads from the API's shapes only: `{"mode":"detect"}`,
/// `{"mode":"none"}` and `{"mode":"column","column":<name>}`, with no other field.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Raw")]
pub enum LabelChoice {
    /// The engine detects the target.
    Detect,
    /// No target: the label is declined and layer 2 measures nothing.
    None,
    /// The named column is the target, compared as exact bytes.
    Column {
        /// The column's name.
        column: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    mode: String,
    column: Option<String>,
}

impl TryFrom<Raw> for LabelChoice {
    type Error = String;

    fn try_from(raw: Raw) -> Result<Self, String> {
        match (raw.mode.as_str(), raw.column) {
            ("detect", None) => Ok(Self::Detect),
            ("none", None) => Ok(Self::None),
            ("column", Some(column)) => Ok(Self::Column { column }),
            _ => Err("not a label choice".to_owned()),
        }
    }
}

impl LabelChoice {
    /// The text the commitment covers: `detect`, `none` or `column:<name>`.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Detect => "detect".to_owned(),
            Self::None => "none".to_owned(),
            Self::Column { column } => format!("column:{column}"),
        }
    }

    /// The job id that commits to this choice: keccak256 of the domain, the 32 nonce bytes and the text, with a column
    /// name taken as exact bytes. `None` for a column with no name and when the text is longer than
    /// [`MAX_TEXT_BYTES`].
    #[must_use]
    pub fn commitment(&self, nonce: &Bytes32) -> Option<Bytes32> {
        if matches!(self, Self::Column { column } if column.is_empty()) {
            return None;
        }
        let text = self.text();
        if text.len() > MAX_TEXT_BYTES {
            return None;
        }
        let mut hasher = Keccak256::new();
        hasher.update(DOMAIN.as_bytes());
        hasher.update(nonce.0);
        hasher.update(text.as_bytes());
        Some(Bytes32(hasher.finalize().into()))
    }
}
