/// Где живёт величина.
///
/// Пространства не пересекаются между собой: смещение 0 в регистровом файле и
/// адрес 0 в памяти — разные варноды, и никакая арифметика их не сближает.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum Space {
    /// Регистровый файл. `offset` — смещение в байтах внутри файла, а не номер
    /// регистра: именно поэтому AL, AH, AX, EAX и RAX перестают быть пятью
    /// сущностями и становятся пятью окнами.
    Register,
    /// Слот кадра, адресуемый относительно его начала.
    ///
    /// В A2 не порождается ничем: лифтер работает со стеком через `Ram` по
    /// вычисленному адресу. Пространство заведено здесь, потому что кадр
    /// восстанавливает стадия A3, и заводить его тогда означал бы менять тип,
    /// на который к тому моменту сошлётся весь анализ.
    Stack,
    /// Память по вычисленному адресу.
    Ram,
    /// Константа. `offset` — само значение, а не адрес.
    Const,
    /// Временная величина внутри одной инструкции: то, чему в машине нет имени.
    Temp,
}

/// Атом промежуточного представления: `(пространство, смещение, размер)`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Varnode {
    pub space: Space,
    /// Для `Const` — значение; для остальных пространств — смещение в байтах.
    pub offset: u64,
    /// Размер в байтах.
    pub size: u16,
}

impl Varnode {
    pub fn reg(offset: u64, size: u16) -> Self {
        Self { space: Space::Register, offset, size }
    }

    pub fn temp(offset: u64, size: u16) -> Self {
        Self { space: Space::Temp, offset, size }
    }

    pub fn ram(offset: u64, size: u16) -> Self {
        Self { space: Space::Ram, offset, size }
    }

    pub fn constant(value: u64, size: u16) -> Self {
        Self { space: Space::Const, offset: value, size }
    }

    /// Первое смещение за концом варнода.
    ///
    /// `saturating`, потому что `offset` у `Ram` — настоящий адрес, который
    /// может стоять у самого потолка адресного пространства.
    pub fn end(&self) -> u64 {
        self.offset.saturating_add(u64::from(self.size))
    }

    /// Пересекаются ли два варнода хотя бы одним байтом.
    ///
    /// Разные пространства не пересекаются никогда, даже при совпадающих
    /// смещениях.
    ///
    /// Варнод нулевого размера не пересекается ни с чем, и проверка на это
    /// стоит здесь не для красоты: обычная формула полуоткрытых интервалов
    /// `a.start < b.end && b.start < a.end` молча предполагает, что оба
    /// интервала непусты, и на пустом даёт ложное «да» — но только если он
    /// стоит строго внутри другого, а не у края. То есть ошибка проявляется
    /// не на границе, где её ищут, а в середине.
    pub fn overlaps(&self, other: &Varnode) -> bool {
        self.size != 0
            && other.size != 0
            && self.space == other.space
            && self.offset < other.end()
            && other.offset < self.end()
    }

    /// Лежит ли `other` целиком внутри `self`.
    ///
    /// Варнод нулевого размера не содержится ни в чём и не содержит ничего:
    /// он не обозначает ни одного байта, и трактовать его как пустое
    /// подмножество значило бы отвечать «да» на вопрос, которого IR не
    /// задаёт.
    pub fn contains(&self, other: &Varnode) -> bool {
        self.size != 0
            && other.size != 0
            && self.space == other.space
            && other.offset >= self.offset
            && other.end() <= self.end()
    }
}

/// Варнод в виде, пригодном для чтения человеком.
///
/// Имён регистров здесь нет и быть не может: `vect-ir` не знает, что x86
/// существует, и `reg[0]:8` — это честно всё, что ему известно. Расшифровку
/// в `rax` даст тот, кто знает таблицу, — а до тех пор смещение и ширина
/// говорят ровно то, что варнод и есть.
impl std::fmt::Display for Varnode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.space {
            Space::Const => write!(f, "{:#x}:{}", self.offset, self.size),
            Space::Register => write!(f, "reg[{}]:{}", self.offset, self.size),
            Space::Temp => write!(f, "t{}:{}", self.offset, self.size),
            Space::Stack => write!(f, "stack[{}]:{}", self.offset, self.size),
            Space::Ram => write!(f, "ram[{:#x}]:{}", self.offset, self.size),
        }
    }
}
