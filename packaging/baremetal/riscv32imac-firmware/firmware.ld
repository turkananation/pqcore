/* Placeholder RV32IMAC linker script for the PQCore firmware example.
 *
 * The memory map is illustrative, not a board claim. Regions overflow into
 * the stack and fail the link via the ASSERT at the end.
 */
ENTRY(_start)

MEMORY
{
    FLASH : ORIGIN = 0x20000000, LENGTH = 1M
    RAM   : ORIGIN = 0x80000000, LENGTH = 64K
}

_stack_start = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS
{
    .text : {
        KEEP(*(.text._start))
        *(.text .text.*)
        *(.rodata .rodata.*)
    } > FLASH

    .data : {
        __sdata = .;
        *(.data .data.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
        *(.sdata .sdata.*)
        __edata = .;
    } > RAM AT > FLASH
    __sidata = LOADADDR(.data);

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

    ASSERT(__ebss <= _stack_start, "RAM overflow: .data/.bss reached the stack")
    ASSERT(__edata <= _stack_start, "RAM overflow: .data reached the stack")
}
