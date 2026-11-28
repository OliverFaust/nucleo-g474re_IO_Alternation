/*
 * csp_trace_device.h -- the device header for CSP4CMSIS in the Debug-Trace configuration
 * (CSP4CMSIS_DEVICE_HEADER="csp_trace_device.h"; Debug and Release use "stm32g4xx.h" directly).
 *
 * The trace ring backend (lib/csp4cmsis/src/csp_trace_ring.c) enables the cycle counter through
 * DCB->DEMCR, the CMSIS 6 name of the Debug Control Block. The CMSIS-Core of STM32Cube FW_G4
 * (Drivers/CMSIS/Include/core_cm4.h) names the same register CoreDebug->DEMCR. The two names below
 * map one to the other; the library stays unmodified.
 *
 * Adapted from DISCO_L475VG_IOT01A_Thingspeak's Core/Inc/csp_trace_device.h (tag csp4cmsis-v1.0).
 */
#ifndef CSP_TRACE_DEVICE_H
#define CSP_TRACE_DEVICE_H

#include "stm32g4xx.h"

#ifndef DCB
#define DCB                   CoreDebug
#define DCB_DEMCR_TRCENA_Msk  CoreDebug_DEMCR_TRCENA_Msk
#endif

#endif /* CSP_TRACE_DEVICE_H */
