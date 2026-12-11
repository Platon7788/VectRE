//! Path-free MCP inputs and admission against an already parsed image. No runner.

use schemars::JsonSchema;
use serde::Deserialize;
use vect_image::Image;
use vect_image::emulate::budget::{LimitError, RequestedLimits, ValidatedLimits};
use vect_image::emulate::{Argument, Convention, MAX_ARGUMENTS, Refusal, Request, parse_argument};

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Abi {
    Win64,
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
}

impl From<Abi> for Convention {
    fn from(abi: Abi) -> Self {
        match abi {
            Abi::Win64 => Self::Win64,
            Abi::Cdecl => Self::Cdecl,
            Abi::Stdcall => Self::Stdcall,
            Abi::Fastcall => Self::Fastcall,
            Abi::Thiscall => Self::Thiscall,
        }
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum CallArg {
    /// Unsigned decimal or 0x-prefixed hexadecimal, as a string to preserve 64 bits.
    Word {
        value: String,
    },
    Hex {
        value: String,
    },
    Text {
        value: String,
    },
    Utf16 {
        value: String,
    },
    Out {
        size: usize,
    },
}

impl CallArg {
    fn convert(self) -> Result<Argument, &'static str> {
        match self {
            Self::Word { value } => match parse_argument(&value)? {
                word @ Argument::Word(_) => Ok(word),
                _ => Err("word requires an unsigned decimal or 0x number"),
            },
            Self::Hex { value } => parse_argument(&format!("hex:{value}")),
            Self::Text { value } => parse_argument(&format!("text:{value}")),
            Self::Utf16 { value } => parse_argument(&format!("utf16:{value}")),
            Self::Out { size } => Ok(Argument::Out(size)),
        }
    }
}

#[derive(Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Budget {
    instructions: Option<u64>,
    wall_ms: Option<u64>,
    api_calls: Option<u64>,
    host_payload_bytes: Option<u64>,
}

impl Budget {
    fn validate(self) -> Result<ValidatedLimits, LimitError> {
        RequestedLimits {
            instructions: self.instructions,
            wall_ms: self.wall_ms,
            api_calls: self.api_calls,
            host_payload_bytes: self.host_payload_bytes,
        }
        .validate()
    }
}

/// Shared call fields. The host-specific envelope must separately bind the
/// operation to an already loaded image and to the human's authorization.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CallInput {
    /// One absolute virtual address inside executable code of the already loaded PE.
    pub(crate) addr: u64,
    pub(crate) abi: Option<Abi>,
    #[serde(default)]
    pub(crate) args: Vec<CallArg>,
    #[serde(default)]
    pub(crate) budget: Budget,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum AdmissionError {
    #[error(transparent)]
    Budget(#[from] LimitError),
    #[error(transparent)]
    Request(#[from] Refusal),
    #[error("{0}")]
    Input(&'static str),
}

pub(crate) struct Admitted {
    request: Request,
    limits: ValidatedLimits,
}

impl CallInput {
    pub(crate) fn validate(self) -> Result<Admitted, AdmissionError> {
        let limits = self.budget.validate()?;
        if self.args.len() > MAX_ARGUMENTS {
            return Err(Refusal::TooManyArguments.into());
        }
        let args = self
            .args
            .into_iter()
            .map(CallArg::convert)
            .collect::<Result<Vec<_>, _>>()
            .map_err(AdmissionError::Input)?;
        let request = Request {
            entry: self.addr,
            abi: self.abi.map(Into::into),
            args,
            steps: limits.instructions(),
        };
        request.validate()?;
        Ok(Admitted { request, limits })
    }
}

impl Admitted {
    /// Validate source, ABI width, scalar words and executable VA against
    /// the in-memory image; no path lookup, data read or job start occurs.
    pub(crate) fn bind(
        mut self,
        image: &Image,
    ) -> Result<(Request, ValidatedLimits), AdmissionError> {
        // A dump runs in its process (`run_dump_with_limits`): its width and
        // executable memory are the image's.
        let x64 = match image.pe() {
            Some(pe) => pe.is_64_bit(),
            None if image.is_dump() => image.bits() == 64,
            None => return Err(Refusal::NotPe.into()),
        };
        let abi =
            self.request.abi.unwrap_or(if x64 { Convention::Win64 } else { Convention::Cdecl });
        if x64 != (abi == Convention::Win64) {
            return Err(Refusal::AbiWidth.into());
        }
        if !x64
            && let Some(i) = self.request.args.iter().position(
                |arg| matches!(arg, Argument::Word(word) if u32::try_from(*word).is_err()),
            )
        {
            return Err(Refusal::ArgumentWidth { argument: i + 1 }.into());
        }
        let va = self.request.entry;
        let executable = match image.pe() {
            Some(pe) => va
                .checked_sub(pe.base())
                .and_then(|delta| u32::try_from(delta).ok())
                .is_some_and(|rva| pe.is_code_rva(rva)),
            None => image.is_executable(va),
        };
        if !executable {
            return Err(Refusal::EntryNotExecutable { va }.into());
        }
        self.request.abi = Some(abi);
        Ok((self.request, self.limits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shared_input_admits_its_exact_scalars_and_limits_but_no_path() {
        let fields = json!({
            "addr": 0x401000,
            "abi": "cdecl",
            "args": [{"kind":"word", "value":"0x2a"}],
            "budget": {"instructions": 9, "wall_ms": 100}
        });
        let admitted =
            serde_json::from_value::<CallInput>(fields.clone()).unwrap().validate().unwrap();
        assert_eq!(admitted.request.entry, 0x401000);
        assert_eq!(admitted.request.abi, Some(Convention::Cdecl));
        assert_eq!(admitted.request.args, [Argument::Word(42)]);
        assert_eq!(admitted.limits.instructions(), 9);
        assert_eq!(admitted.limits.wall_ms(), 100);
        assert_eq!(admitted.request.steps, admitted.limits.instructions());
        let mut with_path = fields;
        with_path["path"] = json!("not-an-input");
        assert!(serde_json::from_value::<CallInput>(with_path).is_err());
    }

    #[test]
    fn a_supplied_budget_is_never_clamped() {
        let input: CallInput = serde_json::from_value(json!({
            "addr": 0x401000, "budget": {"wall_ms": 120_001}
        }))
        .unwrap();
        assert!(matches!(input.validate(), Err(AdmissionError::Budget(_))));
    }
}
