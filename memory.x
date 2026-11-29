/*
 * RV32 bare-metal example memory map.
 *
 * FLASH must stay below 0x8000_0000 (INT32_MAX + 1).  riscv-rt 0.13 places
 * `.eh_frame`/`.eh_frame_hdr` in an unallocated INFO section at address 0,
 * and rust-lld resolves their R_RISCV_32_PCREL relocations against text.
 * With an origin of 0x8000_0000 those deltas exceed the signed 32-bit range
 * and linking fails with "relocation R_RISCV_32_PCREL out of range".
 */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 256K
  RAM (rwx)   : ORIGIN = 0x08040000, LENGTH = 64K
}

REGION_ALIAS("REGION_TEXT", FLASH);
REGION_ALIAS("REGION_RODATA", FLASH);
REGION_ALIAS("REGION_DATA", RAM);
REGION_ALIAS("REGION_BSS", RAM);
REGION_ALIAS("REGION_HEAP", RAM);
REGION_ALIAS("REGION_STACK", RAM);

_hart_stack_size = 16K;
