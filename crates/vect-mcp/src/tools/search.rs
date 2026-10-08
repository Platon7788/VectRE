//! Search adapter; image analysis stays in vect-db.
use super::*;
use sha2::{Digest as _, Sha256};

#[derive(Debug, thiserror::Error)]
enum SearchPageError {
    #[error(transparent)]
    Cursor(#[from] cursor::CursorError),
    #[error(transparent)]
    Search(#[from] SearchError),
}

impl VectServer {
    pub(super) async fn read_search(
        &self,
        Parameters(SearchArgs {
            image,
            mode,
            query,
            addr,
            case_sensitive,
            whole,
            scope,
            limit,
            cursor,
        }): Parameters<SearchArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let mode: SearchMode = mode.parse().map_err(invalid)?;
        if mode == SearchMode::Insn && addr.or(scope).is_none() {
            return Err(invalid(SearchError::NeedAddr));
        }
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let overlay = self.overlay_of(&slot).await?.unwrap_or_default();
        let limit = page_limit(limit)?;
        // Overlay changes do not necessarily patch the image; bind them too.
        let encoded = serde_json::to_vec(&(
            mode.as_str(),
            query.trim(),
            addr,
            case_sensitive,
            whole,
            scope,
            &overlay,
        ))
        .map_err(invalid)?;
        let key = scope_of("search", slot.id(), &hex(&Sha256::digest(encoded)));
        let versioned = slot.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Result<(String, SearchOut), SearchPageError> {
                let version = versioned.version();
                let from =
                    cursor::Cursor::resume(cursor.as_deref(), &key, version)?.map_or(0, |c| c.pos);
                let (found, _) = listed(db, img, &path);
                // MEM-2: все имена — только поиску по имени.
                let names = if mode == SearchMode::Name {
                    fold_names(db, img, found, &overlay)
                } else {
                    BTreeMap::new()
                };
                let q = SearchQuery {
                    mode,
                    query: &query,
                    insn_addr: addr,
                    names: &names,
                    overlay: &overlay,
                };
                // Отмена запроса видна поиску: флаг задания потока.
                let opts = SearchOptions {
                    case_sensitive,
                    whole,
                    scope,
                    from,
                    limit: Some(limit),
                    cancel: vect_db::job_flag(),
                };
                let (hits, truncated) = vect_db::search_bounded(db, img, &q, &opts)?;
                let text = vect_print::search(&path, mode, &query, &hits, truncated);
                let items = hits.iter().map(SearchHitOut::of).collect();
                let next_cursor = hits
                    .last()
                    .filter(|_| truncated)
                    .and_then(|h| h.addr.checked_add(1))
                    .map(|from| cursor::Cursor::at(&key, from, version).encode());
                Ok((text, SearchOut { total: hits.len(), truncated, items, next_cursor }))
            })
            .await
            .map_err(read_failed)?;
        // Отказ образа (адрес не функция) — ответ с `is_error`, как у
        // `vectre` в stderr; неверный запрос — `invalid_params`.
        match answer {
            Ok((text, value)) => both(text, &value),
            Err(SearchPageError::Search(SearchError::NeedFunction { addr })) => {
                Ok(refused(format!("{addr:#x} is not a function in {}", slot.path)))
            }
            Err(SearchPageError::Search(SearchError::Cancelled)) => {
                Err(read_failed(ReadError::Cancelled))
            }
            Err(e) => Err(invalid(e)),
        }
    }
}
