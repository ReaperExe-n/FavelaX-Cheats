; x64 direct syscall stubs (HellsGate pattern)
; build with nasm -f win64

section .text

global NtOpenProcess_Direct
global NtReadVirtualMemory_Direct
global NtWriteVirtualMemory_Direct
global NtQuerySystemInformation_Direct

extern g_ssn_table

NtOpenProcess_Direct:
    mov r10, rcx
    mov eax, [rel g_ssn_table + 0]
    syscall
    ret

NtReadVirtualMemory_Direct:
    mov r10, rcx
    mov eax, [rel g_ssn_table + 4]
    syscall
    ret

NtWriteVirtualMemory_Direct:
    mov r10, rcx
    mov eax, [rel g_ssn_table + 8]
    syscall
    ret

NtQuerySystemInformation_Direct:
    mov r10, rcx
    mov eax, [rel g_ssn_table + 12]
    syscall
    ret