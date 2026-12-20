/* SPDX-License-Identifier: MIT */
/* Closed freestanding, integer-only SH-4 application for cross-ABI testing.
 * Every control lives in this program. It does not call or imitate an OS.
 */
typedef unsigned int word;
typedef __UINTPTR_TYPE__ integer_pointer;
typedef word *stack_pointer;
_Static_assert(sizeof(word) == 4 && sizeof(stack_pointer) == 4, "32-bit GNU SH ABI required");

extern void sh4_coop_init_014(stack_pointer volatile *, stack_pointer, void (*)(void));
extern void sh4_coop_swap_014(stack_pointer volatile *, stack_pointer);
extern word a14_stack_pointer(void);

enum { MAIN, A, B };
struct sample { word event, owner, value, address, actual_sp; };
struct report { word marker, length, format, count; struct sample samples[8]; };
static volatile struct report *const report = (volatile struct report *)0xac00c000u;
static stack_pointer volatile *const saved = (stack_pointer volatile *)0xac01c000u;
static const word tops[] = {0xac010000u, 0xac012000u, 0xac014000u};

static void send(word id, word actor, volatile word *local)
{
    word count = report->count;
    if (count >= 8) { for (;;) {} }
    volatile struct sample *out = &report->samples[count];
    out->event = id;
    out->owner = actor;
    out->value = *local;
    out->address = (word)(integer_pointer)local;
    out->actual_sp = a14_stack_pointer();
    report->count = count + 1u;
}

static void yield(word out, word in)
{
    sh4_coop_swap_014(&saved[out], saved[in]);
}

/* Keep six integer arguments so the compiler must use both registers and
 * stack slots, even under optimization. */
__attribute__((noipa)) static word combine(word base, word x1, word x2,
                                           word x3, word x4, word x5)
{
    return base + 3u*x1 + 5u*x2 + 7u*x3 + 11u*x4 + 13u*x5;
}

__attribute__((noinline)) static word a_inner(word input)
{
    volatile word local = input;
    send(2, A, &local);
    yield(A, B);
    local = combine(local, 2, 3, 4, 5, 6);
    send(5, A, &local);
    return local + 17u;
}

__attribute__((noreturn)) static void a_entry(void)
{
    volatile word local = a_inner(A14_MARKER);
    send(6, A, &local);
    yield(A, B);
    for (;;) {}
}

__attribute__((noreturn)) static void b_entry(void)
{
    volatile word local = 37;
    send(3, B, &local);
    yield(B, MAIN);
    local = combine(local, 3, 4, 5, 6, 7);
    send(7, B, &local);
    yield(B, MAIN);
    for (;;) {}
}

void a14_program(void)
{
    volatile word local = 19;
    for (word i = 0; i < 3; i++) {
        *(volatile word *)(integer_pointer)(tops[i] - 256u) = 0x014cb000u + i;
        *(volatile word *)(integer_pointer)tops[i] = 0x014c7000u + i;
    }
    sh4_coop_init_014(&saved[A], (stack_pointer)(integer_pointer)tops[A], a_entry);
    sh4_coop_init_014(&saved[B], (stack_pointer)(integer_pointer)tops[B], b_entry);
    send(1, MAIN, &local);
    yield(MAIN, A);
    local = combine(local, 1, 2, 3, 4, 5);
    send(4, MAIN, &local);
    yield(MAIN, A);
    local = combine(local, 6, 7, 8, 9, 10);
    send(8, MAIN, &local);
    report->length = sizeof(report->samples);
    report->format = 0x000e0001u;
    report->marker = 0x34314143u;
}
