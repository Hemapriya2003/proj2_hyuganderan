CS 458/558 Programming Assignment 2
Name: Hemapriya Yuganderan
B-Number: B01106021
Language: Python 3

Files:
- attack.py
- README.txt
- attack_string
- shell_string
- vuln_program.c

================================================================================
Part 1: Buffer Overflow -> Redirect Execution to target()
================================================================================

Compilation:
    gcc -fno-stack-protector -z execstack -fno-pie -no-pie -m32 -O0 -g vuln_program.c -o vuln_program

Finding target() address:
    nm vuln_program | grep " target"
    -> In my case: 08049196

Generating the attack string:
    python3 attack.py 08049196

Verifying the exploit:
    ./vuln_program < attack_string

Observed output:
    You have entered the correct passwd

--------------------------------------------------------------------------------
Explanation:
--------------------------------------------------------------------------------
The prompt() function has the following stack layout when called:

    [ buf (8 bytes) | local vars (8 bytes) | saved %ebp (4 bytes) | return addr (4 bytes) ]

gets() reads input into buf with no length check, allowing overflow beyond the
8-byte buffer. To reach and overwrite the return address (%eip), we need to
write past: buf (8) + local vars (8) + saved %ebp (4) = 20 bytes of padding.

The payload is:
    20 bytes of 'A' (padding) + target() address in little-endian (4 bytes)

struct.pack("<I", addr) writes the address in little-endian format as required
by x86. When prompt() executes its RET instruction, it pops our overwritten
value off the stack into %eip, jumping directly to target() instead of
returning to main().

================================================================================
Part 2: Shellcode Injection -> Launch /bin/sh
================================================================================

Compilation: same command as Part 1.

Generating the shellcode payload:
    python3 attack.py shellcode ffffd448

Running with ASLR disabled:
    setarch `uname -m` -R ./vuln_program < shell_string

Observed output:
    $ whoami
    hyuganderan

--------------------------------------------------------------------------------
Explanation:
--------------------------------------------------------------------------------
The shellcode payload overwrites the stack as follows:

    [ padding (20 bytes) | guessed addr (4 bytes) | NOP sled (100 bytes) | shellcode ]

The overflow writes past the 8-byte buf in prompt(), through local vars and
saved %ebp (20 bytes total padding), and overwrites the return address with
a guessed stack address pointing into the NOP sled.

The NOP sled (100 x 0x90 bytes) and shellcode are placed at higher stack
addresses, i.e., they are written beyond the return address slot during the
overflow. When prompt() returns, %eip is set to the guessed address, which
lands somewhere in the NOP sled. The CPU executes the no-op instructions
(each 0x90 does nothing and advances %eip by 1), sliding down until it
reaches the shellcode. The shellcode then opens /dev/tty and executes
/bin/sh, launching a shell.

The buf address was found using GDB:
    gdb -q ./vuln_program
    (gdb) break prompt
    (gdb) run
    (gdb) p &buf          -> 0xffffd3b8
    (gdb) info registers  -> esp: 0xffffd3b0

The guessed address 0xffffd448 was chosen to land in the middle of the NOP
sled. GDB slightly shifts stack addresses compared to normal execution (due
to environment variable differences), so the guessed address was adjusted
upward from the GDB-observed buf address. The 100-byte NOP sled provides a
wide landing window to tolerate this offset variation.

ASLR was disabled using setarch to keep stack addresses stable across runs.

================================================================================
Status: Both Part 1 and Part 2 are fully complete and verified working.
================================================================================
