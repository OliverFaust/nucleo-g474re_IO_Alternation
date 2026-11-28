/* csp_trace.ld -- RAM trace ring of CSP4CMSIS (csp_trace_ring.h; defined in
 * Core/Src/csp_trace_board.c), Debug-Trace configuration only: a second linker script next to
 * STM32G474RETX_FLASH.ld, passed only in Debug-Trace (G++ linker, other flags: -Wl,-T,../csp_trace.ld).
 * INSERT adds .csp_trace to the main script, after .bss in RAM, so the main script's
 * ._user_heap_stack check counts the ring.
 * Not at 0x10000000 as on the STM32L475: on the STM32G474 that is CCM SRAM, which is also mapped at
 * 0x20018000 inside the main script's 128 KB RAM region, where the main stack is.
 * NOLOAD: the debugger's load does not write it; csp_trace_ring_init() initialises it.
 * Adapted from DISCO_L475VG_IOT01A_Thingspeak's csp_trace.ld (tag csp4cmsis-v1.0). */
SECTIONS
{
  .csp_trace (NOLOAD) :
  {
    . = ALIGN(32);
    KEEP(*(.csp_trace))
    . = ALIGN(32);
  }
}
INSERT AFTER .bss;
