.intel_syntax noprefix
.text
.p2align 4
.globl write_steps
.def write_steps
.scl 2
.type 32
.endef
.seh_proc write_steps
write_steps:
    .seh_endprologue
    mov dword ptr [rcx], 17
    mov eax, dword ptr [rcx + 16]
    add eax, 29
    mov dword ptr [rcx + 4], eax
    mov dword ptr [rcx + 8], 41
    mov dword ptr [rcx + 12], 53
    mov eax, dword ptr [rcx + 12]
    ret
.seh_endproc

# The debugger never executes this function. Its return paths live in a separate section
# so the fixture can model missing code in a saved analysis while preserving the PE.
.section .missing,"xr"
.globl missing_body
.def missing_body
.scl 2
.type 32
.endef
missing_body:
    cmp ecx, 1
    je absent_one
    cmp ecx, 2
    je absent_two
    cmp ecx, 3
    je absent_three
    cmp ecx, 4
    je absent_four
    cmp ecx, 5
    je absent_five
    ret

.section .absent,"xr"
absent_one:
    ret
absent_two:
    ret
absent_three:
    ret
absent_four:
    ret
absent_five:
    ret

.section .zcode,"xr"
.globl after_gap
.def after_gap
.scl 2
.type 32
.endef
after_gap:
    mov eax, 7
    ret
