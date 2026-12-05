/* The build supplies CIE_WORD for the Linux ABI or GNU GDB extended layout. */
.text
.globl _start,unwind_probe,checkpoint,returned
.type _start,@function
_start:
    call unwind_probe
returned:
    mov $60,%eax
    xor %edi,%edi
    syscall
.size _start,.-_start
.type unwind_probe,@function
unwind_probe:
    sub $144,%rsp
checkpoint:
    nop
    add $144,%rsp
    ret
.size unwind_probe,.-unwind_probe
.section .forge_frames,"a",@progbits
.balign 8
cie:
.long -1
.quad cie_end-cbody
cbody:
CIE_WORD 0
.byte 1
.asciz "zR"
.byte 1,0x78,16,1,0x1b
.byte 0x0c,7,8,0x90,1
.balign 8
cie_end:
fde:
.long -1
.quad fde_end-fbody
fbody:
CIE_WORD .-cie
.long unwind_probe-.
.long probe_end-unwind_probe
.byte 0,0x47,0x0e,0x98,1
.balign 8
fde_end:
.text
probe_end:

/* A single search-table entry identifies the FDE and the first covered PC. */
.section .forge_index,"a",@progbits
eh_index:
.byte 1,0x1b,3,0x3b
.long cie-.
.long 1
.long unwind_probe-eh_index
.long fde-eh_index
.section .note.GNU-stack,"",@progbits
