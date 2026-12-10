//! `triage` (W1, FACTS 54): сводка файла PE для разбора образца — хэши для
//! поиска (SHA-256, authentihash, imphash, Rich hash), чем собран, .NET,
//! overlay, контрольная сумма, защиты, находки rdex. Строки —
//! [`vect_image::triage::rows`], те же, что печатают GUI и `vectre triage`.
//!
//! Файл читается заново и сверяется с открытым образом; другой файл по
//! тому же пути, дамп или регион — ответ-отказ с причиной. Патчи образа в
//! сводку не входят: она о файле на диске.

use std::path::PathBuf;

use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use schemars::JsonSchema;
use serde::Serialize;
use vect_image::triage::Refusal;
use vect_image::triage::rows::{Row, Value};

use super::args::ImageArgs;
use super::{both, join_failed, refused};
use crate::VectServer;
use crate::status::code;

/// Ответ `triage`.
#[derive(Serialize, JsonSchema)]
pub struct TriageOut {
    pub image: String,
    pub path: String,
    /// Строки в порядке показа: `identity`, `build`, `structure`,
    /// `mitigations`, `findings`.
    pub rows: Vec<TriageRowOut>,
}

/// Строка сводки.
#[derive(Serialize, JsonSchema)]
pub struct TriageRowOut {
    pub section: &'static str,
    /// Устойчивое имя (`identity.sha256`); элементы списка повторяют своё.
    pub key: &'static str,
    /// Число, флаг, текст (`0x…`, хэш в hex, описание) или `null`, когда
    /// этого в файле нет или rdex отказался прочесть (`refused`).
    pub value: TriageValueOut,
    /// Почему rdex не прочёл это поле; нет — прочёл.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

#[derive(Serialize, JsonSchema)]
#[serde(untagged)]
pub enum TriageValueOut {
    Number(u64),
    Flag(bool),
    Text(String),
    Absent(Option<()>),
}

pub(crate) fn rows_out(rows: &[Row]) -> Vec<TriageRowOut> {
    rows.iter()
        .map(|r| {
            let (value, refused) = match &r.value {
                Value::Count(n) => (TriageValueOut::Number(*n), None),
                Value::Hex(n) => (TriageValueOut::Text(format!("{n:#x}")), None),
                Value::Flag(b) => (TriageValueOut::Flag(*b), None),
                Value::Text(t) => (TriageValueOut::Text(t.clone()), None),
                Value::Absent => (TriageValueOut::Absent(None), None),
                Value::Refused(why) => (TriageValueOut::Absent(None), Some(why.clone())),
            };
            TriageRowOut { section: r.section.name(), key: r.key, value, refused }
        })
        .collect()
}

/// Текст ответа: как у `vectre triage`.
fn text_of(path: &str, rows: &[Row]) -> String {
    let mut text = format!("{path}: triage of the file on disk\n");
    let mut section = None;
    for r in rows {
        if section != Some(r.section) {
            section = Some(r.section);
            text.push_str(&format!("[{}]\n", r.section.name()));
        }
        text.push_str(&format!("  {:<34} {}\n", r.key, r.value.display()));
    }
    text
}

#[tool_router(router = triage_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "triage",
        description = "Сводка файла PE для разбора образца: SHA-256 файла, authentihash, imphash, Rich hash и записи Rich (чем собран), дата сборки, подсистема, .NET, overlay, контрольная сумма, DVRT, защиты (ASLR, DEP, CFG, CET…) и находки rdex (упаковщик, W+X, энтропия, точка входа вне кода). Файл читается заново и сверяется с открытым образом; дамп, регион или другой файл по пути — отказ с причиной. Патчи образа не учитываются. Ничего не меняет.",
        output_schema = schema_for_type::<TriageOut>()
    )]
    async fn triage(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let id = slot.id().to_owned();
        let path = slot.path.clone();
        let file = PathBuf::from(&path);
        let got = tokio::task::spawn_blocking(move || {
            vect_image::triage::of_file(slot.image(), &file).map(|t| t.rows())
        })
        .await
        .map_err(join_failed)?;
        match got {
            Ok(rows) => {
                let text = text_of(&path, &rows);
                both(text, &TriageOut { image: id, path, rows: rows_out(&rows) })
            }
            Err(why) => {
                let head = match why {
                    Refusal::NotAFile => code::NOT_A_FILE,
                    Refusal::Changed(_) => code::FILE_CHANGED,
                    Refusal::Read(_) | Refusal::NotPe(_) => code::ANALYSIS_REFUSED,
                };
                Ok(refused(format!("{head}: {path}: {why}")))
            }
        }
    }
}
