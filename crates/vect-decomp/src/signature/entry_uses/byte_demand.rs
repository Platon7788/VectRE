//! Checked byte-transfer shapes and the architectural fence on new deferrals.

use smallvec::SmallVec;

use super::{
    BlockId, Carry, Exhausted, Meter, OpCode, Operand, Part, SsaFunc, SsaOp, ValueId, Work,
    value_size, whole,
};

/// An arithmetic path can reduce demand only if a real slice can observe it.
const ARITHMETIC: u8 = 1;
const SLICE: u8 = 2;

#[derive(Clone, Copy)]
pub(super) struct Edge {
    pub(super) input: ValueId,
    pub(super) part: Part,
    pub(super) operand: usize,
}

enum Node<'a> {
    Op { edges: SmallVec<[Edge; 2]>, marks: u8 },
    Phi(&'a [(BlockId, ValueId)]),
}

impl Node<'_> {
    fn marks(&self) -> u8 {
        match self {
            Self::Op { marks, .. } => *marks,
            Self::Phi(_) => 0,
        }
    }

    fn inputs(&self) -> impl Iterator<Item = ValueId> + '_ {
        let (ops, phi): (&[Edge], &[(BlockId, ValueId)]) = match self {
            Self::Op { edges, .. } => (edges, &[]),
            Self::Phi(args) => (&[], args),
        };
        ops.iter().map(|edge| edge.input).chain(phi.iter().map(|&(_, v)| v))
    }
}

/// Byte transfers newly eligible for deferral. The ordinary slot bookkeeping
/// in the parent still works for definitions outside this plan.
#[derive(Default)]
pub(super) struct Plan<'a> {
    nodes: Vec<Option<Node<'a>>>,
    eligible: Vec<bool>,
}

impl<'a> Plan<'a> {
    pub(super) fn build(
        ssa: &'a SsaFunc,
        carry: &Carry,
        meter: &mut Meter,
    ) -> Result<Self, Exhausted> {
        // A very common leaf has neither a wide arithmetic value nor a slice
        // of one. No graph or architectural reachability work in that case.
        let mut marks = 0;
        'probe: for block in &ssa.blocks {
            for op in &block.ops {
                meter.spend_ops(1)?;
                if let Some(node) = exact_op(ssa, op) {
                    marks |= node.marks();
                    if marks == (ARITHMETIC | SLICE) {
                        break 'probe;
                    }
                }
            }
        }
        if marks != (ARITHMETIC | SLICE) {
            return Ok(Self::default());
        }

        let n = ssa.values.len();
        meter.spend_ops(n as u64)?;
        let mut nodes: Vec<Option<Node<'_>>> = (0..n).map(|_| None).collect();
        for block in &ssa.blocks {
            for op in &block.ops {
                meter.spend_ops(1)?;
                if let Some(out) = op.output
                    && let Some(where_) = nodes.get_mut(out.index())
                {
                    let exact = exact_op(ssa, op);
                    if exact.is_none() && carry.transparent(ssa, op) {
                        // An unsupported legacy transfer can conceal an
                        // implicit reader. Keep old inference for it all.
                        return Ok(Self::default());
                    }
                    *where_ = exact;
                }
            }
            for phi in &block.phis {
                meter.spend_ops(1 + phi.args.len() as u64)?;
                let width = value_size(ssa, phi.output);
                if (1..=64).contains(&width)
                    && !phi.args.is_empty()
                    && phi.args.iter().all(|&(_, arg)| value_size(ssa, arg) == width)
                    && let Some(where_) = nodes.get_mut(phi.output.index())
                {
                    *where_ = Some(Node::Phi(&phi.args));
                } else {
                    // An unmodelled phi can carry architectural state.
                    return Ok(Self::default());
                }
            }
        }
        let mut sets = Sets::new(n);
        for (i, node) in nodes.iter().enumerate() {
            if let Some(node) = node {
                for arg in node.inputs() {
                    meter.spend_ops(1)?;
                    // A shared entry operand or opaque load cannot connect
                    // otherwise unrelated forward/backward byte slices.
                    if nodes.get(arg.index()).is_some_and(Option::is_some) {
                        sets.join(i, arg.index(), meter)?;
                    }
                }
            }
        }
        let mut flags = vec![0u8; n];
        for (i, node) in nodes.iter().enumerate() {
            if let Some(node) = node {
                let set = sets.root(i, meter)?;
                flags[set] |= node.marks();
            }
        }
        let mut eligible = vec![false; n];
        let mut any = false;
        for (i, node) in nodes.iter().enumerate() {
            if node.is_some() && flags[sets.root(i, meter)?] == (ARITHMETIC | SLICE) {
                eligible[i] = true;
                any = true;
            }
        }
        if !any {
            return Ok(Self::default());
        }

        // Architecture state is not ABI read evidence. It is a hard
        // barrier to removing an old eager root beneath a byte it can see.
        // Project the implicit mask across assembly slices: a final write
        // to EAX can retain the backing slot's old *upper* half without
        // returning the overwritten lower half computed by an earlier add.
        let mut fence = Work::new(n);
        let seed = |work: &mut Work, v: ValueId, mask: u64| {
            if eligible.get(v.index()).copied().unwrap_or(false) {
                work.add(v, mask & whole(value_size(ssa, v)));
            }
        };
        vect_analysis::visit_architectural_escape_values(
            ssa,
            |n| meter.spend_ops(n),
            |v| seed(&mut fence, v, whole(value_size(ssa, v))),
        )?;
        while let Some(v) = fence.ready.pop() {
            fence.queued[v.index()] = false;
            meter.spend_ops(1)?;
            let mask = fence.bits[v.index()];
            match &nodes[v.index()] {
                Some(Node::Op { edges, .. }) => {
                    meter.spend_ops(edges.len() as u64)?;
                    for e in edges {
                        seed(&mut fence, e.input, e.part.carry(mask));
                    }
                }
                Some(Node::Phi(args)) => {
                    meter.spend_ops(args.len() as u64)?;
                    for &(_, arg) in *args {
                        seed(&mut fence, arg, mask);
                    }
                }
                None => {}
            }
        }
        for (allowed, implicit) in eligible.iter_mut().zip(fence.bits) {
            *allowed &= implicit == 0;
        }

        Ok(Self { nodes, eligible })
    }

    pub(super) fn edges(&self, out: ValueId) -> Option<&[Edge]> {
        if !self.eligible.get(out.index()).copied().unwrap_or(false) {
            return None;
        }
        match self.nodes.get(out.index())?.as_ref()? {
            Node::Op { edges, .. } => Some(edges),
            Node::Phi(_) => None,
        }
    }
}

fn exact_op<'a>(ssa: &SsaFunc, op: &SsaOp) -> Option<Node<'a>> {
    let output = value_size(ssa, op.output?);
    if !(1..=64).contains(&output) {
        return None;
    }
    let width = |input: &Operand| match *input {
        Operand::Value(v) => value_size(ssa, v),
        Operand::Const { size, .. } => size,
    };
    let mut edges = SmallVec::new();
    let mut push = |index, part| {
        if let Operand::Value(input) = op.inputs[index] {
            edges.push(Edge { input, part, operand: index });
        }
    };
    let marks = match (op.code, op.inputs.as_slice()) {
        (OpCode::Copy, [input]) if width(input) == output => {
            push(0, Part::Same);
            0
        }
        (OpCode::SubPiece, [input, Operand::Const { value: offset, .. }])
            if (1..=64).contains(&width(input))
                && offset.checked_add(u64::from(output))? <= u64::from(width(input)) =>
        {
            push(0, Part::Slice(*offset));
            if output < width(input) { SLICE } else { 0 }
        }
        (OpCode::IntZExt | OpCode::IntSExt, [input]) if (1..output).contains(&width(input)) => {
            // The x86 lifter obtains the full product by multiplying
            // extended operands. The low bytes do not need the sign byte
            // unless a reader actually asks for an extended byte.
            let inside = width(input);
            let part = if op.code == OpCode::IntSExt {
                Part::Sign(inside)
            } else {
                Part::Low(u64::from(inside))
            };
            push(0, part);
            0
        }
        (OpCode::Piece, [high, low])
            if width(high) != 0
                && width(low) != 0
                && width(high).checked_add(width(low))? == output =>
        {
            let split = u64::from(width(low));
            push(0, Part::High(split));
            push(1, Part::Low(split));
            0
        }
        (OpCode::IntAdd | OpCode::IntSub | OpCode::IntMult, [a, b])
            if width(a) == output && width(b) == output =>
        {
            push(0, Part::Prefix);
            push(1, Part::Prefix);
            if output > 1 { ARITHMETIC } else { 0 }
        }
        (OpCode::IntNegate, [input]) if width(input) == output => {
            push(0, Part::Prefix);
            if output > 1 { ARITHMETIC } else { 0 }
        }
        (OpCode::IntAnd | OpCode::IntOr | OpCode::IntXor, [a, b])
            if width(a) == output && width(b) == output =>
        {
            push(0, Part::Same);
            push(1, Part::Same);
            if output > 1 { ARITHMETIC } else { 0 }
        }
        (OpCode::IntNot, [input]) if width(input) == output => {
            push(0, Part::Same);
            if output > 1 { ARITHMETIC } else { 0 }
        }
        _ => return None,
    };
    Some(Node::Op { edges, marks })
}

/// Undirected components of exact definitions, with no reverse-edge table.
struct Sets {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl Sets {
    fn new(n: usize) -> Self {
        Self { parent: (0..n).collect(), rank: vec![0; n] }
    }

    fn root(&mut self, mut i: usize, meter: &mut Meter) -> Result<usize, Exhausted> {
        meter.spend_ops(1)?;
        while self.parent[i] != i {
            meter.spend_ops(1)?;
            self.parent[i] = self.parent[self.parent[i]];
            i = self.parent[i];
        }
        Ok(i)
    }

    fn join(&mut self, a: usize, b: usize, meter: &mut Meter) -> Result<(), Exhausted> {
        let (mut a, mut b) = (self.root(a, meter)?, self.root(b, meter)?);
        if a != b {
            if self.rank[a] < self.rank[b] {
                std::mem::swap(&mut a, &mut b);
            }
            self.parent[b] = a;
            self.rank[a] += u8::from(self.rank[a] == self.rank[b]);
        }
        Ok(())
    }
}
