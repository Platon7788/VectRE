/* vm.c — trap_vm: виртуальная машина. Настоящая программа — байткод
 * `code[]` в .rdata; код функции — диспетчер `switch (code[pc++])` с
 * шестью хендлерами (push imm, add, mul, sub, dup, ret) над стеком.
 * Декомпилятор показывает интерпретатор, а не то, что он вычисляет:
 * `(x + 2) * 3` читается только из байткода. Диспетчер — `switch` по
 * таблице переходов: `jmp [table + ecx*4]` на x86, RVA-таблица и `jmp rax`
 * на x64. Хендлеров шесть, а не четыре: MSVC x64 при /Od переходит от
 * цепочки сравнений к таблице только с шести `case` (x86 — с четырёх).
 *
 * Байткод: PUSH 2, ADD, PUSH 3, MUL, RET над стеком [x]; SUB и DUP
 * программой не используются — у машины есть и то, что ей не нужно.
 * Возвращает (x + 2) * 3.
 */
#define NOINLINE __declspec(noinline)

enum { OP_PUSH = 0, OP_ADD = 1, OP_MUL = 2, OP_SUB = 3, OP_DUP = 4, OP_RET = 5 };

static const unsigned char code[] = { OP_PUSH, 2, OP_ADD, OP_PUSH, 3, OP_MUL, OP_RET };

NOINLINE int trap_vm(int x) {
    int stack[8];
    int sp = 0;
    int pc = 0;
    stack[sp++] = x;
    for (;;) {
        switch (code[pc++]) {
        case OP_PUSH:
            stack[sp++] = code[pc++];
            break;
        case OP_ADD:
            sp--;
            stack[sp - 1] += stack[sp];
            break;
        case OP_MUL:
            sp--;
            stack[sp - 1] *= stack[sp];
            break;
        case OP_SUB:
            sp--;
            stack[sp - 1] -= stack[sp];
            break;
        case OP_DUP:
            stack[sp] = stack[sp - 1];
            sp++;
            break;
        case OP_RET:
            return stack[sp - 1];
        default:
            return -1;
        }
    }
}
