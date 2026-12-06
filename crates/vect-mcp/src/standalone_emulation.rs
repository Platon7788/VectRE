//! An operator-approved local stdio handler, not a VectServer/HTTP capability.
//!
//! The operator supplies one file and VA at startup. The connection receives
//! only an already selected snapshot and one nonrenewable permit. Never put
//! this router into the ordinary stdio, bridge, GUI or HTTP server factory.

mod permit;

#[cfg(test)]
mod tests;

use std::fs::OpenOptions;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, ensure};
use rdex::facts::CancelProbe;
use rmcp::handler::server::{
    common::schema_for_type, router::tool::ToolRouter, wrapper::Parameters,
};
use rmcp::model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig};
use rmcp::service::RequestContext;
use rmcp::transport::stdio;
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt as _, tool, tool_handler,
    tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use vect_image::Image;
use vect_image::emulate::budget::ValidatedLimits;
use vect_image::emulate::{Argument, Convention, Request, run_image_with_limits};

use crate::emulation::outcome::{self, Decision, ReceiptOut};
use crate::emulation::request::{Abi, Budget, CallArg, CallInput};
use crate::status::{self, State, Status, code};
use permit::{AttemptError, CallerBinding, CurrentSnapshot, OperatorPermit, Refused, Target};

const MAX_FILE_BYTES: u64 = 16 << 20;
const MAX_IMAGE_BYTES: u64 = 64 << 20;
const GENERATION: u64 = 1;

/// Called only from the binary's explicit local-operator stdio startup branch.
/// No other handler can be obtained from this function.
pub async fn serve_approved_stdio(file: PathBuf, entry: u64) -> anyhow::Result<()> {
    let image = tokio::task::spawn_blocking(move || open_selected_file(&file))
        .await
        .context("loading the operator-selected local PE")??;
    let stop = CancellationToken::new();
    let _stop_on_drop = stop.clone().drop_guard();
    let handler = ApprovedStdio::new(image, entry, stop.clone())?;
    let source = Arc::clone(&handler.source);
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    let running = tokio::select! {
        signal = &mut interrupt => {
            signal.context("waiting for local interrupt")?;
            return Ok(());
        }
        running = handler.serve_with_ct(stdio(), stop.clone()) => {
            running.context("initializing approved stdio")?
        }
    };
    let waiting = running.waiting();
    tokio::pin!(waiting);
    let ended = tokio::select! {
        ended = &mut waiting => ended,
        signal = &mut interrupt => {
            stop.cancel();
            source.permit.revoke();
            signal.context("waiting for local interrupt")?;
            waiting.await
        }
    };
    stop.cancel();
    source.permit.revoke();
    ended.context("waiting for approved stdio to stop")?;
    Ok(())
}

fn open_selected_file(path: &Path) -> anyhow::Result<Image> {
    // The operator owns this local startup path and its directory. No tool
    // request supplies a path. The path helper and final no-follow handle
    // assume the operator controls the parent directories.
    let local = vect_perf::recorded_path::recorded_path(path)
        .map_err(|_| anyhow::anyhow!("approval requires an absolute local PE file"))?;
    let before = std::fs::symlink_metadata(&local).context("checking the selected PE file")?;
    ensure!(before.is_file(), "approval requires a regular PE file");
    ensure!(before.len() <= MAX_FILE_BYTES, "selected PE file exceeds the approval limit");
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(OPEN_REPARSE_POINT).share_mode(1);
    }
    let file = options.open(local).context("opening the selected PE file")?;
    let actual = file.metadata().context("checking the selected PE handle")?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const REPARSE_POINT: u32 = 0x400;
        ensure!(
            actual.file_attributes() & REPARSE_POINT == 0,
            "approval does not follow a reparse file"
        );
    }
    ensure!(actual.is_file(), "approval requires a regular PE file");
    ensure!(actual.len() <= MAX_FILE_BYTES, "selected PE file exceeds the approval limit");
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("reading the selected PE file")?;
    ensure!(bytes.len() as u64 <= MAX_FILE_BYTES, "selected PE file exceeds the approval limit");
    ensure!(bytes.starts_with(b"MZ"), "approval requires a supported PE file");
    Image::open_bytes(&bytes).map_err(|_| anyhow::anyhow!("approval requires a supported PE file"))
}

struct Source {
    image: Arc<Image>,
    target: Target,
    caller: CallerBinding,
    permit: OperatorPermit<Image>,
}

#[derive(Clone)]
struct ApprovedStdio {
    source: Arc<Source>,
    shutdown: CancellationToken,
    tool_router: ToolRouter<Self>,
}

struct PreparedOperation {
    abi: Option<Convention>,
    args: Vec<Argument>,
    limits: ValidatedLimits,
}

/// A separate wire envelope: the common `CallInput` has an address for GUI
/// proposals, but this connection cannot express its own target.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct OnceInput {
    abi: Option<Abi>,
    #[serde(default)]
    args: Vec<CallArg>,
    #[serde(default)]
    budget: Budget,
}

impl ApprovedStdio {
    fn new(image: Image, entry: u64, shutdown: CancellationToken) -> anyhow::Result<Self> {
        let pe = image.pe().ok_or_else(|| anyhow::anyhow!("approval requires a PE, not a dump"))?;
        ensure!(
            pe.size_of_image() <= MAX_IMAGE_BYTES,
            "selected PE image exceeds the approval limit"
        );
        ensure!(
            image.is_executable(entry),
            "approval address must be executable in the selected PE"
        );
        let image = Arc::new(image);
        // The opaque ID is private: there is exactly this one snapshot in
        // the connection; agent arguments do not contain a target selector.
        let target = Target { image_id: 1, entry };
        let caller = CallerBinding::new();
        let opened = CurrentSnapshot { generation: GENERATION, image: &image };
        let permit = OperatorPermit::authorize_at_startup(&caller, target, opened);
        let source = Arc::new(Source { image, target, caller, permit });
        let mut tool_router = Self::tool_router();
        for route in tool_router.map.values_mut() {
            if let Some(schema) = route.attr.output_schema.as_mut() {
                status::inject_schema(Arc::make_mut(schema));
            }
        }
        Ok(Self { source, shutdown, tool_router })
    }

    fn prepare_input(&self, input: OnceInput) -> Result<PreparedOperation, McpError> {
        // Validate normalized argument data, budget, ABI and x86 width before
        // spending the permit. Discard the address from the prepared payload.
        let (request, limits) = CallInput {
            addr: self.source.target.entry,
            abi: input.abi,
            args: input.args,
            budget: input.budget,
        }
        .validate()
        .and_then(|admitted| admitted.bind(&self.source.image))
        .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
        Ok(PreparedOperation { abi: request.abi, args: request.args, limits })
    }

    async fn dispatch_once(
        &self,
        input: OnceInput,
        request_stop: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        if self.shutdown.is_cancelled() || request_stop.is_cancelled() {
            return receipt(Decision::Cancelled);
        }
        let prepared = self.prepare_input(input);
        if self.shutdown.is_cancelled() || request_stop.is_cancelled() {
            return receipt(Decision::Cancelled);
        }
        let current = CurrentSnapshot { generation: GENERATION, image: &self.source.image };
        let grant = self
            .source
            .permit
            .try_consume(Some(&self.source.caller), self.source.target, Some(current), prepared)
            .map_err(|e| match e {
                AttemptError::InvalidOperation(error) => error,
                AttemptError::Refused(Refused::AlreadyUsed) => {
                    McpError::invalid_params("operator approval has already been used", None)
                }
                AttemptError::Refused(_) => {
                    McpError::invalid_params("no current operator approval", None)
                }
            })?;
        let (image, target, prepared, withdrawn) = grant.into_parts();
        let limits = prepared.limits;
        // Dropping the RPC future does not interrupt an already running
        // spawn_blocking task. The extra drop guard gives it a real stop probe.
        let drop_stop = CancellationToken::new();
        let _stop_on_drop = drop_stop.clone().drop_guard();
        let shutdown = self.shutdown.clone();
        let cancel: CancelProbe = Arc::new(move || {
            request_stop.is_cancelled()
                || shutdown.is_cancelled()
                || drop_stop.is_cancelled()
                || withdrawn.is_cancelled()
        });
        let result = tokio::task::spawn_blocking(move || {
            let request = Request {
                entry: target.entry,
                abi: prepared.abi,
                args: prepared.args,
                steps: limits.instructions(),
            };
            run_image_with_limits(&image, request, limits, Some(cancel))
        })
        .await
        .map_err(|_| McpError::internal_error("approved emulation worker failed", None))?;
        receipt(outcome::project(result, limits))
    }
}

fn receipt(decision: Decision) -> Result<CallToolResult, McpError> {
    let (state, code) = match &decision {
        Decision::Returned { .. } => (State::Ok, None),
        Decision::Stopped { .. } if decision.is_budget() => {
            (State::BudgetExhausted, Some(code::BUDGET_EXHAUSTED))
        }
        Decision::Stopped { .. } => (State::Partial, None),
        Decision::Refused { .. } => (State::Refused, None),
        Decision::Cancelled => (State::Cancelled, Some(code::CANCELLED)),
        _ => return Err(McpError::internal_error("unexpected approved invocation state", None)),
    };
    let text = format!("approved invocation: {}\n", decision.label());
    let mut result =
        status::both_with(text, &ReceiptOut::new(decision), &Status::with(state, code, None))?;
    if matches!(state, State::Refused | State::Cancelled) {
        result.is_error = Some(true);
    }
    Ok(result)
}

#[tool_router]
impl ApprovedStdio {
    #[tool(
        name = "emulate_once",
        description = "Run the single local PE function explicitly approved when this stdio process was started. No path, address, retry, or second run.",
        output_schema = schema_for_type::<ReceiptOut>()
    )]
    async fn emulate_once(
        &self,
        Parameters(input): Parameters<OnceInput>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch_once(input, ctx.ct).await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for ApprovedStdio {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("vectre-mcp-approved-stdio", env!("CARGO_PKG_VERSION")))
            .with_instructions("This connection owns one operator-approved function invocation, not general emulation access.")
    }
}
