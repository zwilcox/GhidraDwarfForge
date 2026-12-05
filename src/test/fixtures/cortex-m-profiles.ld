/* The harness substitutes each board's code and data origins. */
ENTRY(Reset_Handler)
MEMORY
{
    FLASH (rx) : ORIGIN = @FLASH_ORIGIN@, LENGTH = 256K
    RAM (rwx) : ORIGIN = @RAM_ORIGIN@, LENGTH = 16K
}
_stack_top = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS
{
    .vectors : { KEEP(*(.vectors)) } > FLASH
    .note.gnu.build-id : { *(.note.gnu.build-id) } > FLASH
    .text : { *(.text*) *(.rodata*) } > FLASH
    .ARM.extab : { *(.ARM.extab*) } > FLASH
    .ARM.exidx : { *(.ARM.exidx*) } > FLASH
    .data :
    {
        . = ALIGN(4);
        _sdata = .;
        *(.data*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT> FLASH
    _sidata = LOADADDR(.data);
    .bss (NOLOAD) :
    {
        . = ALIGN(4);
        _sbss = .;
        *(.bss*) *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM
    ASSERT(_ebss < _stack_top - 0x1000, "fixture overlaps the reserved stack")
}
