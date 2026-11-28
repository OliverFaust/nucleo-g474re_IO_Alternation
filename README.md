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
- `tools/capture.py` - trace capture (see Tracing); `tools/trace/` and `trace/` - CSP4CMSIS's trace decoder, unmodified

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

## Tracing

A third build configuration, **Debug-Trace**, records what the process network does while it runs, and shows it as a timeline in [Perfetto](https://ui.perfetto.dev). `Debug` and `Release` are not affected, and `application.cpp` is the same in all three.

### What is recorded

CSP4CMSIS's trace hooks (`CSP4CMSIS_TRACE`) write an event for each rendezvous, each ALT guard offered and selected, each wait and resume of a process, and FreeRTOS adds every thread switch. Each event is a 16-byte record in a RAM ring (`CSP4CMSIS_TRACE_BACKEND_RING`): a time stamp from the cycle counter (`DWT->CYCCNT`, 170 MHz), the event, a sequence number and two values (object addresses, a guard index). **No channel data is recorded**: the trace shows that the Merger sent to Generator1, not which number.

| | |
|---|---|
| Ring | `csp_trace_ring`, 4096 records + 32-byte header = 65568 bytes of RAM, after `.bss` (`csp_trace.ld`), not touched by flashing; cleared at every start |
| When full | the oldest records are overwritten; this example writes about 220 records/s, so the ring holds the last ~18 s |
| Heartbeat | one record per second from the tick hook, so the 32-bit cycle counter can be unwrapped |
| Cost | +2.6 KB flash, +64 KB RAM against Debug |
| Files | `csp_trace_board.c`, `csp_trace_device.h`, `csp_trace.ld`, the `USER CODE Defines` section of `FreeRTOSConfig.h`, and the defines of Debug-Trace in `.cproject` |

### Build Debug-Trace

In STM32CubeIDE: **Project → Build Configurations → Set Active → Debug-Trace**, then **Project → Build Project**. The result is `Debug-Trace/nucleo-g474re_IO_Alternation.elf`. Put it on the board with `python3 tools/capture.py --flash` (Method 2), or with STM32CubeProgrammer:

```bash
STM32_Programmer_CLI -c port=SWD mode=UR -w Debug-Trace/nucleo-g474re_IO_Alternation.elf -v -rst
```

The board then runs Debug-Trace as usual (the same console output) and fills the ring. Both methods below read the ring from the running board over the ST-LINK: the core is halted for the copy, then runs on.

### Method 1: by hand with GDB

The tools are in STM32CubeIDE's `plugins/` folder (on Linux, for example `~/st/stm32cubeide_2.1.0/plugins`): `ST-LINK_gdbserver` in `*stlink-gdb-server*/tools/bin`, `arm-none-eabi-gdb` in `*gnu-tools-for-stm32*/tools/bin`, and `STM32_Programmer_CLI`, which the GDB server needs, in `*cubeprogrammer*/tools/bin`. `python3 tools/capture.py --help` does not need the board; run `python3 tools/capture.py` without a board and it prints the paths it found before it stops.

1. In a first terminal, start the GDB server in **attach** mode (`-g`: no download, no reset; the board keeps running):
   ```bash
   ST-LINK_gdbserver -p 61234 -l 1 -d -g -cp <plugins>/<...cubeprogrammer...>/tools/bin
   ```
   Wait for `Waiting for debugger connection...`.
2. In a second terminal, in the project folder:
   ```bash
   mkdir -p trace_out
   arm-none-eabi-gdb Debug-Trace/nucleo-g474re_IO_Alternation.elf
   ```
3. In GDB:
   ```text
   (gdb) target remote localhost:61234
   (gdb) print &csp_trace_ring
   (gdb) dump binary memory trace_out/ring.bin &csp_trace_ring ((char *)&csp_trace_ring) + sizeof(csp_trace_ring)
   (gdb) detach
   (gdb) quit
   ```
   `target remote` halts the core: the console stops printing. `print` must show an address `0x2000....` and `<csp_trace_ring>`; `No symbol "csp_trace_ring"` means GDB was started with the Debug ELF. `detach` lets the board run on. `trace_out/ring.bin` must be 65568 bytes.
4. The GDB server ends by itself after `detach` (if it does not, stop it with Ctrl+C). Then decode (below).

**In STM32CubeIDE** the same is the shared launch configuration **Debug-Trace (attach, dump)** (the file `Debug-Trace (attach, dump).launch` in the project): **Run → Debug Configurations… → STM32 C/C++ Application → Debug-Trace (attach, dump) → Debug**. It uses `Debug-Trace/nucleo-g474re_IO_Alternation.elf`, does not build, download or reset, and halts the core where it is. Then type the `print` and `dump` commands of step 3 in the **Debugger Console**, with an absolute path for the dump (`/home/<you>/trace_out/ring.bin`; GDB does not create folders), and end the session with **Disconnect**. Do not use **Run → Debug As** or the debug button for this: they start a launch that downloads the active configuration and resets the board, and the reset clears the ring.

### Method 2: tools/capture.py

```bash
python3 tools/capture.py --flash --seconds 10
```

flashes Debug-Trace, lets it run 10 s, then does the steps of Method 1 (GDB server in attach mode, GDB in batch mode: halt, dump, detach) and the decoding below, into `trace_out/`. Without `--flash` it reads the board as it is; without `--seconds` it halts at once. It uses only Python 3's standard library. It finds the tools from `--cubeide PATH`, the environment variable `CUBEIDE`, or the usual install folders, prints the paths it chose, and stops if it finds more than one STM32CubeIDE:

```bash
python3 tools/capture.py --cubeide ~/st/stm32cubeide_2.1.0 --seconds 10
```

**Check that the ST-LINK it uses is the NUCLEO's:** `capture.py --flash` writes to whatever board is connected (with several boards, the first one), and an STM32 of another family then simply faults; `trace_out/flash.log` names the board (`Board : NUCLEO-G474RE`, `Device ID : 0x469`). `--serial SN` chooses the ST-LINK if more than one is connected, `--out DIR` another output folder; `--help` lists everything. Only one debugger can use the ST-LINK: end any STM32CubeIDE debug session first. A serial terminal on the virtual COM port can stay open.

### Decoding (both methods)

`capture.py` runs these itself. After Method 1, run them by hand (`--nm` is `arm-none-eabi-nm` from the same `tools/bin` as GDB, unless it is on the `PATH`):

```bash
python3 tools/trace/ring2log.py trace_out/ring.bin -o trace_out/events.log --report trace_out/ring_report.txt
python3 tools/trace/decode.py -a Debug-Trace/nucleo-g474re_IO_Alternation.elf -I trace/FreeRTOS_ring.scvd \
    --no-eventlist --nm <path>/arm-none-eabi-nm trace_out/events.log -o trace_out/events.csv \
    --summary trace_out/summary.txt --checks trace_out/checks.json --stable trace_out/stable.csv \
    --perfetto trace_out/trace.json
```

**Check the ring report** (`trace_out/ring_report.txt`) first:

```text
records kept: 2251 (write index 0..2250); overwritten 0; dropped 0; torn 0; orphan continuation records 0
```

`torn 0`: no record was half-written when the core was halted; `orphan ... 0`: no multi-record event was cut by the ring's wrap; `overwritten` > 0 only means the ring was full. `--no-eventlist` is the normal path: `decode.py` reads the records itself; Arm's `eventlist` (CMSIS-Toolbox) is optional (`capture.py` uses it if it is on the `PATH` or `EVENTLIST` names it).

### Looking at it in Perfetto

Open <https://ui.perfetto.dev> in Chrome and drag `trace_out/trace.json` onto it (**Open trace file**). Perfetto runs in the browser and does not upload the file; **do not use its Share button**, which does.

- **One process per thread, named by `name()`.** Each process class in `application.cpp` overrides `name()`: the Merger returns `"Merger"`, and each Generator returns the name it is given in `MainApp_Task` (`"Generator1"`, `"Generator2"`). When a process starts, CSP4CMSIS records this name (a `ProcessName` event; it is also the FreeRTOS thread name, at most 15 characters), and the decoder adds the channels the process used: `Merger — ALT in: …generator2Merger1, …generator2Merger2; out: …merger2Generator1, …merger2Generator2`, `Generator1 — in: …merger2Generator1; out: …generator2Merger1`, and the same for `Generator2`. `mainAppControlBlock`, `Timer_TCB.1` and `Idle_TCB.3` are MainApp, the timer task and the idle task. Each process has a **running** track (the thread has the CPU) and a **waiting** track (blocked in a CSP operation: `waiting on channel (read) …`, `waiting on channel (write) …`).
- **Names after the ring has wrapped.** The name events are written once, at start-up. A capture taken after the ring has wrapped (about 18 s after a reset, `overwritten` > 0 in the ring report) has lost them, and then shows each process under the symbol of its object instead, `MainApp_Task(void*)::merger`, `MainApp_Task(void*)::generator1`, `MainApp_Task(void*)::generator2`, without the channel list. Capture within about 18 s of a reset (`capture.py --flash --seconds 10` does) to see the names.
- **A Generator's delay is not a CSP wait.** `osDelay(100 + random() % 401)` blocks the thread in FreeRTOS, not in a channel operation, so it is not a slice on the **waiting** track: it is the gap, a few hundred milliseconds long, between the Generator's receive and its send, with nothing on either track.
- **Rendezvous as linked slices.** Each completed rendezvous is a short slice `rendezvous <channel>` on the **events** track of the writer and of the reader, joined by a flow arrow from writer to reader.
- **ALT selections as instants.** Each `fairSelect()` that returns is an `AltSelected` instant on the Merger's **events** track; its argument `guard=` is the index that `fairSelect()` returned (0: sent to Generator1, 1: sent to Generator2, 2: received from Generator1, 3: received from Generator2), so there is one instant for each console line, just after the rendezvous it completed.

### Conformance and proof (optional)

```bash
python3 tools/capture.py --seconds 10 --prove
```

**For this example it checks nothing:** the library's models (CSP4CMSIS `ca2610a`) cover an Alternative with at most three guards, or two rendezvous input guards, and a rendezvous channel only when no Alternative uses it. The Merger's four guards, two of them output guards, match none of them, and so do its four channels: `trace_out/conf/match.txt` lists the 5 parts with the reason (`unmatched: 4 channel guards (the model has up to 3)`, ...), the summary is `0 checks, coverage 0.0 %`, and `--prove` runs ProB 0 times. The tools are here for the programs that the models do cover. This example's own model, `docs/formal/io_alternation.csp` (above), is checked with ProB directly and is not used by `csp_trace.py`.

`--prove` runs `tools/trace/csp_trace.py`, which cuts the decoded trace into the parts that the library's own CSP models describe (rendezvous channels, Alternatives), checks that each recorded part is a trace of its model, checks the stable points, and checks that deliberately broken copies of the trace (`--mutate`) are rejected. The models are in `tools/trace/formal/` (CSP4CMSIS's `docs/formal`, not this example's `docs/formal/io_alternation.csp`); the results go to `trace_out/conf/`. If `PROBCLI` names ProB's `probcli`, it then proves these checks with ProB (`csp_trace.py --prove`). By hand:

```bash
python3 tools/trace/csp_trace.py trace_out/events.csv --stable trace_out/stable.csv --out trace_out/conf --mutate --models tools/trace/formal
PROBCLI=/path/to/probcli python3 tools/trace/csp_trace.py --prove trace_out/conf --models tools/trace/formal
```

### What was tested

On this board (NUCLEO-G474RE, on-board ST-LINK), Ubuntu Linux, STM32CubeIDE 2.1.0, Python 3: the Debug-Trace build, Method 1 in a terminal, and `capture.py --flash --seconds 10 --prove` (with ProB 1.16.1 installed; it ran 0 checks, see above). The trace was cross-checked against the console of the same run: the 128 `AltSelected` instants were the first 128 Merger lines, in the same order and with the same guard indices, and each Generator alternated receive and send. **Not tested:** Windows and macOS (`capture.py` is written for them but has not been run there, and `csp_trace.py` uses the Unix-only `resource` module), the STM32CubeIDE launch configuration in the GUI, and other STM32CubeIDE versions.

## License and Declaration

MIT License – see the `LICENSE` file. CSP4CMSIS: MIT License, `lib/csp4cmsis/LICENSE`.

Development of this project utilizes AI coding assistants for boilerplate generation, unit test creation, and architectural drafting. All core logic is manually reviewed and verified.

## Acknowledgments
- STMicroelectronics for the HAL library
- FreeRTOS team
