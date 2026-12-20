MEMORY
{
  FLASH : ORIGIN = 0x08000000, LENGTH = 2M
  RAM : ORIGIN = 0x20000000, LENGTH = 320K
  CCRAM : ORIGIN = 0x10000000, LENGTH = 64K
}

/* The same as the board support package's memory.x, on purpose. Its build
 * script runs first, so when both are in the link the linker finds its file
 * before this one: if the two ever disagree, this one is not what runs. */
_stack_start = ORIGIN(RAM) + LENGTH(RAM);
/* The heap (192 KiB) and the rest of .bss come out of the same RAM. */
_stack_size = 32K;
