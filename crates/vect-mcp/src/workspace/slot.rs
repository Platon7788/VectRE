//! Открытый образ: чтения на снимке, патч, seed'ы, версия списка.

use super::*;

impl ImageSlot {
    /// Читаемый идентификатор образа (`Engine.dll`); до того, как слот лёг в
    /// книгу, — путь.
    pub fn id(&self) -> &str {
        self.id.get().map_or(self.path.as_str(), |id| id.0.as_str())
    }

    fn own(&self) -> Option<&headless::OwnSlot> {
        match &self.backend {
            SlotBackend::Own(own) => Some(own),
            SlotBackend::Gui(_) => None,
        }
    }

    /// Засовы `test-hooks` — только у своей базы.
    #[cfg(feature = "test-hooks")]
    fn own_for_hooks(&self) -> &headless::OwnSlot {
        self.own().expect("test hooks hold reads of a headless slot only")
    }

    /// Отчёт об открытии слота (LOG-1).
    pub fn open_reports(&self) -> &[vect_perf::PerfReport] {
        &self.open_reports
    }

    /// Сколько снимков [`Self::with_db`] живо прямо сейчас: от клона базы до
    /// записи журнала после него. Ноль — ни один запрос не держит базу, и
    /// [`Self::patch`] ляжет без ожидания, а [`Self::patches`] уже учёл всё
    /// исполненное. Явный сигнал «обход отпустил снимок» для тестов отмены
    /// вместо ожидания по часам.
    /// У вкладки GUI снимки держит его пул — здесь ноль.
    pub fn live_snapshots(&self) -> usize {
        self.own().map_or(0, headless::OwnSlot::live_snapshots)
    }

    /// Взвести засов чтения ([`crate::test_hooks::ReadHold`]): следующая
    /// попытка [`Self::with_db`] встанет со снимком в руках, пока патч не
    /// поднимет флаг записи. Только фича `test-hooks`.
    #[cfg(feature = "test-hooks")]
    pub fn hold_next_read(&self) -> Arc<crate::test_hooks::ReadHold> {
        let hold = crate::test_hooks::ReadHold::new();
        *self.own_for_hooks().read_hold.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(hold.clone());
        hold
    }

    /// Взвести засов остановки ([`crate::test_hooks::StopHold`]): следующая
    /// попытка [`Self::with_db`], взяв снимок, встанет до замыкания, пока
    /// её не остановят (отмена запроса), — и только тогда исполнит его.
    /// Только фича `test-hooks`.
    #[cfg(feature = "test-hooks")]
    pub fn hold_next_read_until_stopped(&self) -> Arc<crate::test_hooks::StopHold> {
        let hold = crate::test_hooks::StopHold::new();
        *self.own_for_hooks().stop_hold.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(hold.clone());
        hold
    }

    /// Разобранный образ: разрядность, база, точка входа, секции — без
    /// базы и без замка.
    pub fn image(&self) -> &Image {
        &self.image
    }

    pub fn bits(&self) -> u32 {
        self.image.bits()
    }

    /// Выполнить `f` на снимке в `spawn_blocking`. Если патч отменил снимок
    /// посреди запроса, `f` повторяется на новом снимке — не больше
    /// [`MAX_ATTEMPTS`] раз, дальше [`ReadError::Starved`]; `ct` — токен
    /// запроса MCP: проверяется перед каждой попыткой, а погашенный посреди
    /// попытки останавливает само вычисление ([`vect_db::QueryStop`]: флаг
    /// задания потока и локальная отмена salsa снимка — запрос
    /// раскручивается на ближайшем входе в запрос или пробе) и отвечает
    /// [`ReadError::Cancelled`] сразу, не дожидаясь блокирующего потока.
    /// Уроненное будущее `with_db` останавливает вычисление так же.
    ///
    /// После `f` снимок отдаёт `take_executed()` в журнал слота — в том же
    /// блокирующем потоке, уже отпустив снимок, — так [`Self::patches`]
    /// знает, что пересчиталось после каждого патча, даже если будущее
    /// `with_db` уронено, не дождавшись ответа.
    ///
    /// GUI-хост: `f` — задание агента в пуле GUI (класс
    /// [`AgentPriority::Interactive`]) на его базе, тот же предел повторов,
    /// та же остановка; вкладку закрыли — [`ReadError::Closed`].
    pub async fn with_db<T>(
        &self,
        ct: CancellationToken,
        f: impl Fn(&Database, ImageInput) -> T + Send + Sync + 'static,
    ) -> Result<T, ReadError>
    where
        T: Send + 'static,
    {
        // MCP-1 (7c): короткий инструмент — своя очередь пула GUI.
        let prio =
            if reads::is_quick_tool() { AgentPriority::Quick } else { AgentPriority::Interactive };
        self.read(prio, ct, f).await
    }

    /// [`Self::with_db`] для переписи всего образа (`census`, `ssa_census`,
    /// их задачи): в GUI-хосте — класс [`AgentPriority::Bulk`], не больше
    /// одной одновременно и вне доли интерактивных вызовов агента.
    pub async fn with_db_bulk<T>(
        &self,
        ct: CancellationToken,
        f: impl Fn(&Database, ImageInput) -> T + Send + Sync + 'static,
    ) -> Result<T, ReadError>
    where
        T: Send + 'static,
    {
        self.read(AgentPriority::Bulk, ct, f).await
    }

    async fn read<T>(
        &self,
        prio: AgentPriority,
        ct: CancellationToken,
        f: impl Fn(&Database, ImageInput) -> T + Send + Sync + 'static,
    ) -> Result<T, ReadError>
    where
        T: Send + 'static,
    {
        // MEM-1b: корень чтения для сторожа памяти — инструмент и образ.
        let root = reads::root_of(&vect_perf::image_name(Path::new(&self.path)));
        match &self.backend {
            SlotBackend::Own(own) => own.with_db(ct, root, f).await,
            SlotBackend::Gui(gui) => gui.with_db(prio, ct, root, f).await,
        }
    }

    /// Записать `bytes` по адресу `addr` под мьютексом базы. Блокируется,
    /// пока живые снимки не отпустят базу (salsa отменяет их запросы), —
    /// звать из `spawn_blocking`, не с исполнителя tokio. GUI-хост патчей
    /// не делает ([`PatchFailure::InGui`]).
    pub fn patch(&self, addr: u64, bytes: &[u8]) -> Result<PatchOutcome, PatchFailure> {
        Ok(self.own().ok_or(PatchFailure::InGui)?.patch(addr, bytes)?)
    }

    /// Поставить пользовательские seed'ы проекта (RVA) во вход базы — те же,
    /// что UI кладёт через `set_user_seeds` при открытии образа. Без
    /// изменений — ничего не делает; иначе ждёт, пока снимки отпустят базу,
    /// как [`Self::patch`], — звать из `spawn_blocking`. `true` — seed'ы
    /// поменялись (и версия списка функций выросла). У вкладки GUI seed'ы
    /// ставит сам GUI (барьер записи слота) — здесь `false`.
    pub fn set_user_seeds(&self, rvas: &[u64]) -> bool {
        self.own().is_some_and(|own| own.set_user_seeds(self.image.base(), rvas))
    }

    /// MCP-2: решения пользователя об областях кода из проекта (ключ →
    /// слово) во вход базы, как [`Self::set_user_seeds`]; GUI ставит свои
    /// сам — здесь `false`.
    pub fn set_region_policy(&self, words: &BTreeMap<u64, String>) -> bool {
        self.own().is_some_and(|own| own.set_region_policy(self.image.base(), words))
    }

    /// Журнал патчей в порядке применения, с числом пересчётов после каждого
    /// (см. [`AppliedPatch`]).
    pub fn patches(&self) -> Vec<AppliedPatch> {
        self.own().map(headless::OwnSlot::patches).unwrap_or_default()
    }

    pub fn patch_count(&self) -> usize {
        self.own().map_or(0, headless::OwnSlot::patch_count)
    }

    /// Версия списка для курсора страницы — число патчей плюс число смен
    /// seed'ов, **звать из замыкания [`Self::with_db`]**, пока снимок жив.
    /// Там она точна: [`Self::patch`] и [`Self::set_user_seeds`] пишут
    /// журнал под замком `db`, поэтому всё, что легло до клона снимка, уже в
    /// журнале; а новая запись, пока снимок жив, не ложится — `zalsa_mut`
    /// ждёт, когда отпустят все клоны. Прочитанная до снимка (на
    /// исполнителе) версия могла отстать от данных — страница новых данных
    /// со старым штампом, который следующий запрос отверг бы как `stale`.
    /// Ждёт только замок журнала, короткий; замка `db` здесь нет — порядок
    /// `db` → `ledger` не нарушен.
    ///
    /// GUI-хост: версия слота пула ([`GuiLink::slot_version`]) — поколение
    /// записей seed'ов и эпоха вкладки, так же точная изнутри задания.
    pub fn version(&self) -> u64 {
        match &self.backend {
            SlotBackend::Own(own) => own.version(),
            SlotBackend::Gui(gui) => gui.version(),
        }
    }
}
