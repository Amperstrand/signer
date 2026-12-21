/* STM32F469NI, 2 MiB: bank 1 is sectors 0-3 (16 KiB), sector 4 (64 KiB), sectors 5-11 (128 KiB).
   embassy-stm32 exposes bank 1 as three flash regions, one erase size each; embassy-boot swaps
   whole erase pages between ACTIVE and DFU, so its three partitions live in the 128 KiB region
   (0x08020000-0x080FFFFF) and their linker symbols are offsets into that region, which is what
   `from_linkerfile_blocking` expects. The bootloader itself sits in the first 128 KiB. */
MEMORY
{
  FLASH                             : ORIGIN = 0x08000000, LENGTH = 128K
  BOOTLOADER_STATE                  : ORIGIN = 0x08020000, LENGTH = 128K
  ACTIVE                            : ORIGIN = 0x08040000, LENGTH = 256K
  DFU                               : ORIGIN = 0x08080000, LENGTH = 384K
  RAM                         (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
}
__swap_region = 0x08020000;
__bootloader_state_start = ORIGIN(BOOTLOADER_STATE) - __swap_region;
__bootloader_state_end = ORIGIN(BOOTLOADER_STATE) + LENGTH(BOOTLOADER_STATE) - __swap_region;
__bootloader_active_start = ORIGIN(ACTIVE) - __swap_region;
__bootloader_active_end = ORIGIN(ACTIVE) + LENGTH(ACTIVE) - __swap_region;
__bootloader_dfu_start = ORIGIN(DFU) - __swap_region;
__bootloader_dfu_end = ORIGIN(DFU) + LENGTH(DFU) - __swap_region;
