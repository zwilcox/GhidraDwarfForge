/* Linux user-mode entry for the freestanding RISC-V fixture: exit(main()). */
    .section .text._start, "ax", @progbits
    .globl _start
    .type _start, @function
_start:
    .option push
    .option norelax
    lla gp, __global_pointer$
    .option pop
    call main
    li a7, 93
    ecall
    .size _start, . - _start
