.intel_syntax noprefix
.text
.globl entry
.seh_proc entry
entry:
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    lea rcx, [rip + values]
    call split_body
    add rsp, 40
    ret
.seh_endproc

.p2align 4
.globl split_body, hot_end
split_body:
    mov dword ptr [rcx], 17
    jmp cold_start
hot_end:

# This separate function is closer to cold_start than split_body's entry is.
# It gives address lookup a competing symbol inside the hole in the body.
.globl gap_control
gap_control:
    mov eax, 101
    ret
.p2align 5, 0xcc

.globl cold_start, cold_store, cold_end
cold_start:
    mov eax, dword ptr [rcx]
    add eax, 23
cold_store:
    mov dword ptr [rcx + 4], eax
    ret
cold_end:

.data
.p2align 2
values:
    .long 0, 0
