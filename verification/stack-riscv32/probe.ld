/* RV32IMAC stack-measurement probe for qemu-system-riscv32 -machine virt.
 *
 * The stack occupies the top 512 KiB of a 4 MiB RAM window. `_start` paints
 * the whole region before calling Rust; the probe then reports how far the
 * paint was disturbed. The memory map is a qemu `virt` layout, not a board
 * claim.
 */
ENTRY(_start)

MEMORY
{
    RAM : ORIGIN = 0x80000000, LENGTH = 4M
}

_stack_start = ORIGIN(RAM) + LENGTH(RAM);
_stack_bottom = _stack_start - 512K;

SECTIONS
{
    .text : {
        KEEP(*(.text._start))
        *(.text .text.*)
        *(.rodata .rodata.*)
    } > RAM

    .data : {
        __sdata = .;
        *(.data .data.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
        *(.sdata .sdata.*)
        __edata = .;
    } > RAM

    .bss (NOLOAD) : {
        __sbss = .;
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
        __ebss = .;
    } > RAM

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
    }

    ASSERT(__ebss <= _stack_bottom, "RAM overflow: .bss reached the stack")
    ASSERT(__edata <= _stack_bottom, "RAM overflow: .data reached the stack")
}
