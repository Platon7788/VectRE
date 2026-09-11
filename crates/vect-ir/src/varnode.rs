/// Где живёт величина.
///
/// Пространства не пересекаются между собой: смещение 0 в регистровом файле и
/// адрес 0 в памяти — разные варноды, и никакая арифметика их не сближает.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    pub fn overlaps(&self, other: &Varnode) -> bool {
        self.space == other.space && self.offset < other.end() && other.offset < self.end()
    }

    /// Лежит ли `other` целиком внутри `self`.
    pub fn contains(&self, other: &Varnode) -> bool {
        self.space == other.space && other.offset >= self.offset && other.end() <= self.end()
    }
}
