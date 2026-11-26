# CSP4CMSIS Input/Output Alternation Demo for NUCLEO-G474RE

A demonstration of **alternation over input and output guards** (CSP external choice) with the CSP (Communicating Sequential Processes) library CSP4CMSIS on CMSIS-RTOS v2, on an STM32G474RE microcontroller. One Merger process waits in a single `Alternative` on four channel ends at once: it may *send* the next number to either of two Generators, or *receive* a number back from either of them, whichever is possible first. Each Generator takes a number, waits a random 100–500 ms and returns it. The formal CSP model is in [`docs/formal/`](docs/formal/).

The explanations for this code are in the book; the source files deliberately contain no comments.

## Features
- FreeRTOS with the CMSIS-RTOS v2 API (STM32CubeMX `CMSIS_V2` interface)
- CSP4CMSIS 3.2.0, in `lib/csp4cmsis/` (unmodified; see `lib/csp4cmsis/VERSION`)
- Alternation: `Alternative` with two output guards and two input guards, and `fairSelect()`
- Four rendezvous channels, no buffers
- Static processes: stacks and control blocks are static, and `stdout` is unbuffered, so `printf()` does not allocate
- Serial console output via LPUART1, the ST-LINK virtual COM port

## Hardware Requirements
- STM32 Nucleo-G474RE board
- USB cable for power, programming and serial communication

## Software Requirements

Tested with:

| Tool | Version |
|---|---|
| STM32CubeIDE | 2.1.0 (GNU Tools for STM32 14.3.rel1) |
| STM32CubeMX (only to regenerate code) | 6.17.0 |
| STM32Cube FW_G4 | V1.6.3 (FreeRTOS 10.3.1) |
| CSP4CMSIS | 3.2.0, unreleased: branch `dev/tracing`, commit `ca2610a` |

No CMSIS packs are needed: CSP4CMSIS is included as source in `lib/csp4cmsis/`, and FreeRTOS and the HAL come from the STM32CubeMX project.

## Serial Configuration
- Baud Rate: 115200
- Data Bits: 8
- Stop Bits: 1
- Parity: None

## Building with STM32CubeIDE
1. Clone this repository. Any directory will do but not the STM32CubeIDE workspace.
2. Open STM32CubeIDE
3. File → Import → Existing Projects into Workspace
4. Select this directory
5. Build (configuration `Debug` or `Release`) and flash to your Nucleo board (Run → Debug As → STM32 C/C++ Application, or Run As)
6. Open a terminal on the ST-LINK virtual COM port (for example `/dev/ttyACM0` on Linux, a `COM` port on Windows) at 115200 8N1 and press the black reset button B2

The CSP4CMSIS settings are already in the project (G++ compiler, Debug and Release): include path `../lib/csp4cmsis/inc`, and the two defines `CSP4CMSIS_MAX_SYSCALL_INTERRUPT_PRIORITY=5` and `CSP4CMSIS_DEVICE_HEADER="stm32g4xx.h"`; CSP4CMSIS allocates its RTOS objects statically by default and finds FreeRTOS from `FreeRTOS.h` (explained in the [CSP4CMSIS STM32CubeIDE guide](https://github.com/OliverFaust/CSP4CMSIS/blob/main/Documentation/CSP4CMSIS_STM32CubeIDE.md)).

`nucleo-g474re_v10.ioc` can be opened and regenerated (GENERATE CODE): the application's code in `main.c` and `FreeRTOSConfig.h` sits between `USER CODE BEGIN`/`END` markers, and the FreeRTOS settings it needs (heap size, newlib reentrancy, static default task) are stored in the `.ioc`. defaultTask was removed from main.c; if you regenerate the project with CubeMX, delete it again.

## Project Structure
- `Core/` - `main.c` (CubeMX), `application.cpp` (the example)
- `Drivers/` - STM32 HAL, CMSIS and BSP drivers
- `docs/formal/` - CSP-M model of the network, with ProB results
- `lib/csp4cmsis/` - CSP4CMSIS 3.2.0
- `Middlewares/` - FreeRTOS middleware

## The Process Network

```text
                 merger2Generator1        +------------+
          +------------------------------>|            |
          |                               | Generator1 |
          |   +---------------------------|            |
          |   |    generator2Merger1      +------------+
       +--+---v--+
       | Merger  |
       +--+---^--+
          |   |    generator2Merger2      +------------+
          |   +---------------------------|            |
          |                               | Generator2 |
          +------------------------------>|            |
                 merger2Generator2        +------------+
```

| Channel | Type | From → To |
|---|---|---|
| `merger2Generator1` | `Channel<uint32_t>` | Merger → Generator1 |
| `merger2Generator2` | `Channel<uint32_t>` | Merger → Generator2 |
| `generator2Merger1` | `Channel<uint32_t>` | Generator1 → Merger |
| `generator2Merger2` | `Channel<uint32_t>` | Generator2 → Merger |

All four are rendezvous channels (capacity 0): a send completes only when the receiver takes the value.

## How It Works

1. **Generators**: each Generator repeats: read a number from its input channel, wait `100 + random() % 401` ms (a xorshift generator, a different seed for each Generator), and send the same number back. A Generator holds at most one number at a time.
2. **Merger – alternation over input and output guards**: `Alternative alt(toG1 | n, toG2 | n, fromG1 | value, fromG2 | value);` Guards 0 and 1 are *output guards*: they offer the counter `n` to Generator1 or Generator2. Guards 2 and 3 are *input guards*: they accept a returned number into `value`. Each call of `alt.fairSelect()`:
   - waits until at least one guard can complete (a Generator is ready to read, or ready to send);
   - completes **exactly one** rendezvous: it either sends `n` to one Generator, or receives `value` from one, never both, and the other guards are left untouched;
   - returns the index of that guard, and is **fair**: the guards are checked starting after the one selected last time.
3. The Merger prints one line per selection: `G1 <- n` or `G2 <- n` after sending `n` (and then increments `n`), `G1 -> v` or `G2 -> v` after receiving `v`.
4. **Start-up**: `main.c` calls `csp_app_main_init()`, which creates the `MainApp` thread (static 1.5 KB stack). `MainApp` starts the three processes with `Run(InParallel(merger, generator1, generator2), ExecutionMode::StaticNetwork, osPriorityLow)` and exits. `MainApp` runs at a higher priority (`osPriorityBelowNormal`), so the processes first run after it has exited. The Merger has a 2 KB stack, each Generator 1 KB.

An output guard is what makes this example different from a plain input alternation: the Merger does not have to decide in advance whether to hand out the next number or to collect a result. It offers both, and the first Generator that is ready decides. A Generator that is still waiting cannot be given a second number: it is not ready to read.

## Example Console Output

The first lines of a run on the board:

```text
Welcome to STM32 world !

=== STM32 FreeRTOS + CSP4CMSIS bootstrap ===

--- Launching CSP Static Network (Zero-Heap) ---
G1 <- 0
G2 <- 1
G1 -> 0
G1 <- 2
G2 -> 1
G2 <- 3
G1 -> 2
G1 <- 4
G2 -> 3
G2 <- 5
G1 -> 4
G1 <- 6
G1 -> 6
G1 <- 7
G2 -> 5
...
```

**Why the numbers come back out of order:** the numbers are handed out in order (0, 1, 2, …), each to whichever Generator is free, but each Generator waits its own random time before returning its number. Above, Generator2 takes 5 and draws a long delay; meanwhile Generator1 returns 4, takes 6, returns 6 and takes 7, and only then does 5 arrive. Each Generator returns its own numbers in the order it received them; only the interleaving of the two streams varies. With two Generators, at most two numbers are out at any time.

**The console has one owner:** it is a shared resource, and the BSP's console driver (`__io_putchar()`) silently drops the characters of a second thread that prints while the UART is busy, so only the Merger prints while the network runs (MainApp prints before the processes start, at a higher priority).

## Formal Model

[`docs/formal/io_alternation.csp`](docs/formal/io_alternation.csp) models the network in CSP-M, with the counter taken modulo `N = 4`. The Merger is an external choice over `m2g.g!n` (the output guards) and `g2m.g?x` (the input guards); the Generators' delay is a hidden event `wait.g`. The results of ProB 1.16.1 are at the end of the file:

| # | Assertion | Meaning | Result |
|---|---|---|---|
| 1 | `SYSTEM :[deadlock free [F]]` | the network never gets stuck | PASS |
| 2 | `SYSTEM :[divergence free]` | no endless internal activity | PASS |
| 3 | `COUNT(0) [T= …]` | numbers are handed out as 0, 1, 2, … | PASS |
| 4 | `PAIR(G1) [T= …]` | Generator1 returns each number it was given, before taking the next | PASS |
| 5 | `PAIR(G2) [T= …]` | the same for Generator2 | PASS |
| 6 | `ORDERED(0) [T= …]` | all numbers come back in order | **FAIL**, on purpose |

Assertion 6 is expected to fail: ProB's counterexample is `out.G1.0, out.G1.2`, where 2 returns before 1, the same out-of-order return as on the console. The model shows that this is a property of the design, not a fault of the implementation.

## License and Declaration

MIT License – see the `LICENSE` file. CSP4CMSIS: MIT License, `lib/csp4cmsis/LICENSE`.

Development of this project utilizes AI coding assistants for boilerplate generation, unit test creation, and architectural drafting. All core logic is manually reviewed and verified.

## Acknowledgments
- STMicroelectronics for the HAL library
- FreeRTOS team
