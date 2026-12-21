/* Placeholder Cortex-M linker script for the PQCore firmware example.
 *
 * The memory map is illustrative, not a board claim. Regions overflow into
 * the stack and fail the link via the ASSERT at the end.
 */
ENTRY(Reset)

MEMORY
{
    FLASH : ORIGIN = 0x08000000, LENGTH = 512K
    RAM   : ORIGIN = 0x20000000, LENGTH = 128K
}

_stack_start = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS
{
    .vector_table : {
        KEEP(*(.vector_table))
        LONG(_stack_start);
        LONG(Reset);
    } > FLASH

    .text : {
        *(.text .text.*)
        *(.rodata .rodata.*)
    } > FLASH

    .data : {
        __sdata = .;
        *(.data .data.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
        __edata = .;
    } > RAM AT > FLASH
    __sidata = LOADADDR(.data);

    .bss (NOLOAD) : {
        __sbss = .;
        *(.bss .bss.*)
        *(COMMON)
        __ebss = .;
    } > RAM

    /DISCARD/ : {
        *(.ARM.exidx*)
        *(.eh_frame*)
        *(.comment)
    }

    ASSERT(__ebss <= _stack_start, "RAM overflow: .data/.bss reached the stack")
    ASSERT(__edata <= _stack_start, "RAM overflow: .data reached the stack")
}
