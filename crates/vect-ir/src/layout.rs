//! Разбиение регистрового файла на слоты — единицы версионирования SSA.
//!
//! `vect-ir` не знает, что такое x86; какие байты регистрового файла
//! образуют один регистр, говорит лифтер. Слоты не перекрываются, и всякий
//! регистровый варнод лифтера лежит целиком в одном слоте — иначе значение
//! пришлось бы собирать из двух версий, и SSA перестала бы быть SSA.

use crate::{Space, Varnode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterLayout {
    /// Отсортированы по `offset`; не перекрываются.
    slots: Vec<Varnode>,
    /// Подмножество `slots`, которые лифтер назвал флагами: по ABI они
    /// мертвы на возврате и через вызов, и DCE это использует.
    flags: Vec<Varnode>,
}

impl RegisterLayout {
    /// # Panics
    ///
    /// Слоты перекрываются, или флаг — не слот: это ошибка лифтера, а не
    /// данных, и лучше ей быть паникой при построении, чем тихой версией
    /// не того регистра.
    pub fn new(mut slots: Vec<Varnode>, flags: Vec<Varnode>) -> Self {
        slots.sort_by_key(|s| s.offset);
        for w in slots.windows(2) {
            assert!(w[0].end() <= w[1].offset, "слоты {} и {} перекрываются", w[0], w[1]);
        }
        for f in &flags {
            assert!(slots.contains(f), "флаг {f} не является слотом");
        }
        assert!(slots.iter().all(|s| s.space == Space::Register), "слот вне регистрового файла");
        Self { slots, flags }
    }

    /// Слот, целиком содержащий `vn`. Временный — сам себе слот: `Emitter`
    /// выдаёт их с уникальными смещениями и пишет целиком.
    pub fn slot_of(&self, vn: Varnode) -> Option<Varnode> {
        match vn.space {
            Space::Temp => Some(vn),
            Space::Register => {
                let i = self.slots.partition_point(|s| s.offset <= vn.offset);
                let s = *self.slots.get(i.checked_sub(1)?)?;
                s.contains(&vn).then_some(s)
            }
            _ => None,
        }
    }

    pub fn is_flag(&self, slot: Varnode) -> bool {
        self.flags.contains(&slot)
    }

    pub fn slots(&self) -> &[Varnode] {
        &self.slots
    }
}
