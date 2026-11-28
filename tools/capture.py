#!/usr/bin/env python3
"""Capture the CSP4CMSIS trace ring from the board and decode it (Method 2).

    python3 tools/capture.py [--flash] [--seconds N] [--prove] [options]

Steps:
  1. --flash: write the Debug-Trace ELF with STM32_Programmer_CLI (verify,
     then reset: the program starts and the ring is cleared).
  2. Start ST-LINK_gdbserver in attach mode (-g): no download, no reset.
  3. Wait --seconds N (default 0) while the board runs undisturbed.
  4. arm-none-eabi-gdb in batch mode, with a generated command file:
     target remote (connecting halts the core), dump csp_trace_ring to
     ring.bin, print its header, detach (the core runs on).
  5. Stop the GDB server.
  6. tools/trace/ring2log.py and tools/trace/decode.py: events.log,
     ring_report.txt, events.csv, summary.txt, checks.json, stable.csv and
     trace.json (open it at https://ui.perfetto.dev). decode.py uses
     eventlist if it is found (--eventlist, EVENTLIST, PATH), else
     --no-eventlist.
  7. Print the ring report (written, overwritten, dropped, torn, orphans).
  8. --prove: tools/trace/csp_trace.py (conformance against the library's
     models in tools/trace/formal) into conf/, then, if PROBCLI names
     probcli, csp_trace.py --prove conf.

The tools come from an STM32CubeIDE installation: --cubeide PATH, else the
environment variable CUBEIDE, else the usual install locations (it stops if
it finds more than one). Python 3 standard library only.
"""
import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TRACE_TOOLS = REPO / 'tools' / 'trace'
EXE = '.exe' if os.name == 'nt' else ''


def fail(msg):
    sys.exit('capture.py: ' + msg)


def say(msg):
    print('== ' + msg, flush=True)


# ------------------------------------------------------------ the tools
def cubeide_candidates():
    """STM32CubeIDE installations in the usual places (folders that hold plugins/)."""
    home = Path.home()
    system = platform.system()
    if system == 'Windows':
        pats = [(Path('C:/ST'), 'STM32CubeIDE*/STM32CubeIDE'),
                (Path(os.environ.get('ProgramFiles', 'C:/Program Files')), 'STMicroelectronics/STM32CubeIDE*/STM32CubeIDE')]
    elif system == 'Darwin':
        pats = [(Path('/Applications'), 'STM32CubeIDE*.app/Contents/Eclipse'),
                (home / 'Applications', 'STM32CubeIDE*.app/Contents/Eclipse')]
    else:
        pats = [(home / 'st', 'stm32cubeide_*'), (Path('/opt/st'), 'stm32cubeide_*')]
    found = []
    for base, pat in pats:
        if base.is_dir():
            found += [p for p in sorted(base.glob(pat)) if (p / 'plugins').is_dir()]
    return found


def cubeide_root(arg):
    if arg:
        root, how = Path(arg), '--cubeide'
    elif os.environ.get('CUBEIDE'):
        root, how = Path(os.environ['CUBEIDE']), 'CUBEIDE'
    else:
        found = cubeide_candidates()
        if not found:
            fail('no STM32CubeIDE found in the usual places; give --cubeide PATH or set CUBEIDE')
        if len(found) > 1:
            fail('more than one STM32CubeIDE found; choose one with --cubeide PATH or CUBEIDE:\n  '
                 + '\n  '.join(str(p) for p in found))
        root, how = found[0], 'found'
    # Accept the installation folder itself, or its parent on Windows (..._2.1.0/STM32CubeIDE)
    # and the .app on macOS.
    for r in (root, root / 'STM32CubeIDE', root / 'Contents' / 'Eclipse'):
        if (r / 'plugins').is_dir():
            return r, how
    fail('%s (%s) has no plugins/ folder: not an STM32CubeIDE installation' % (root, how))


def plugin_tool(root, plugin, name):
    """The tool in the plugin folder (not .jar); the newest version if there are several."""
    hits = sorted(p for p in root.glob('plugins/*%s*/tools/bin/%s%s' % (plugin, name, EXE)) if p.is_file())
    if not hits:
        fail('%s not found under %s/plugins (*%s*/tools/bin)' % (name, root, plugin))
    return hits[-1]


def find_eventlist(arg):
    if arg:
        return arg
    if os.environ.get('EVENTLIST'):
        return os.environ['EVENTLIST']
    return shutil.which('eventlist')


def project_name():
    m = re.search(r'<name>([^<]+)</name>', (REPO / '.project').read_text())
    return m.group(1) if m else REPO.name


# ------------------------------------------------------------ helpers
def run(cmd, **kw):
    """Run a command (no shell), echo it, return the completed process."""
    print('   $ ' + ' '.join(str(c) for c in cmd), flush=True)
    return subprocess.run([str(c) for c in cmd], **kw)


def ring_symbol(nm, elf):
    """Address and size of csp_trace_ring in the ELF, or None."""
    out = subprocess.run([str(nm), '-S', str(elf)], capture_output=True, text=True).stdout
    for line in out.splitlines():
        f = line.split()
        if len(f) == 4 and f[3] == 'csp_trace_ring':
            return int(f[0], 16), int(f[1], 16)
    return None


class Server:
    """ST-LINK_gdbserver in attach mode; its output is collected by a thread."""
    READY = 'Waiting for debugger connection'

    def __init__(self, exe, port, cubeprog_bin, serial, log):
        cmd = [exe, '-p', str(port), '-l', '1', '-d', '-g', '-cp', cubeprog_bin]
        if serial:
            cmd += ['-i', serial]
        print('   $ ' + ' '.join(str(c) for c in cmd), flush=True)
        self.log = open(log, 'w')
        self.ready = threading.Event()
        self.p = subprocess.Popen([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  stdin=subprocess.DEVNULL, text=True, bufsize=1)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            self.log.write(line)
            self.log.flush()
            if self.READY in line:
                self.ready.set()

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        self.log.close()


def gdb_script(port):
    # Runs with the output folder as working directory, so the dump needs no path
    # (GDB's dump command does not take quoted file names).
    return '\n'.join([
        'set pagination off',
        'set confirm off',
        'target remote localhost:%d' % port,
        'printf "halted at pc = %p, write_count = %u\\n", $pc, csp_trace_ring.header.write_count',
        'dump binary memory ring.bin &csp_trace_ring ((char *)&csp_trace_ring) + sizeof(csp_trace_ring)',
        'print/x csp_trace_ring.header',
        'detach',
        'quit',
        ''])


def report_line(text):
    """The ring report's counts, as one line."""
    m = re.search(r'write count (\d+)', text)
    k = re.search(r'overwritten (\d+); dropped (\d+); torn (\d+); orphan continuation records (\d+)', text)
    if not (m and k):
        return None, None
    w, (o, d, t, orph) = int(m.group(1)), map(int, k.groups())
    return ('written %d, overwritten %d, dropped %d, torn %d, orphans %d' % (w, o, d, t, orph)), (t, orph)


# ------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--cubeide', help='STM32CubeIDE installation folder (default: CUBEIDE, else searched)')
    ap.add_argument('--elf', help='Debug-Trace ELF (default: Debug-Trace/<project>.elf)')
    ap.add_argument('--out', help='output folder (default: trace_out/ in the project)')
    ap.add_argument('--flash', action='store_true', help='write the ELF to the board first (verify, reset)')
    ap.add_argument('--seconds', type=float, default=0, help='let the board run N s before halting it (default 0)')
    ap.add_argument('--port', type=int, default=61234, help='GDB server port (default 61234)')
    ap.add_argument('--serial', help='ST-LINK serial number, if more than one is connected')
    ap.add_argument('--eventlist', help='eventlist executable (default: EVENTLIST, else PATH; none: --no-eventlist)')
    ap.add_argument('--prove', action='store_true',
                    help='also run csp_trace.py (conformance) and, if PROBCLI is set, csp_trace.py --prove')
    a = ap.parse_args()

    root, how = cubeide_root(a.cubeide)
    gdbserver = plugin_tool(root, 'stlink-gdb-server', 'ST-LINK_gdbserver')
    gdb = plugin_tool(root, 'gnu-tools-for-stm32', 'arm-none-eabi-gdb')
    nm = plugin_tool(root, 'gnu-tools-for-stm32', 'arm-none-eabi-nm')
    programmer = plugin_tool(root, 'cubeprogrammer', 'STM32_Programmer_CLI')
    eventlist = find_eventlist(a.eventlist)
    elf = Path(a.elf).resolve() if a.elf else REPO / 'Debug-Trace' / (project_name() + '.elf')
    out = Path(a.out).resolve() if a.out else REPO / 'trace_out'

    say('tools')
    print('   STM32CubeIDE         %s (%s)' % (root, how))
    print('   ST-LINK_gdbserver    %s' % gdbserver)
    print('   arm-none-eabi-gdb    %s' % gdb)
    print('   arm-none-eabi-nm     %s' % nm)
    print('   STM32_Programmer_CLI %s' % programmer)
    print('   eventlist            %s' % (eventlist or 'not found: decode.py --no-eventlist'))
    print('   python               %s' % sys.executable)
    print('   ELF                  %s' % elf)
    print('   output               %s' % out)

    if not elf.is_file():
        fail('%s not found: build the Debug-Trace configuration first' % elf)
    sym = ring_symbol(nm, elf)
    if sym is None:
        fail('%s has no csp_trace_ring: not a Debug-Trace build' % elf)
    ring_addr, ring_size = sym
    print('   csp_trace_ring       0x%08x, %d bytes' % (ring_addr, ring_size))
    out.mkdir(parents=True, exist_ok=True)
    for f in ('ring.bin', 'events.log', 'ring_report.txt', 'events.csv', 'summary.txt', 'checks.json',
              'stable.csv', 'trace.json'):
        (out / f).unlink(missing_ok=True)

    if a.flash:
        say('flash')
        conn = ['-c', 'port=SWD', 'mode=UR'] + (['sn=' + a.serial] if a.serial else [])
        p = run([programmer] + conn + ['-w', elf, '-v', '-rst'], capture_output=True, text=True)
        (out / 'flash.log').write_text(p.stdout + p.stderr)
        if p.returncode != 0 or 'Download verified successfully' not in p.stdout:
            fail('programming failed, see %s' % (out / 'flash.log'))
        print('   verified and reset (log: %s)' % (out / 'flash.log'))

    say('GDB server (attach mode: no download, no reset)')
    server = Server(gdbserver, a.port, programmer.parent, a.serial, out / 'gdbserver.log')
    try:
        if not server.ready.wait(15):
            fail('the GDB server did not start (board connected? another debug session or serial '
                 'tool holding the ST-LINK?), see %s' % (out / 'gdbserver.log'))
        if a.seconds > 0:
            say('the board runs for %g s' % a.seconds)
            time.sleep(a.seconds)
        say('GDB: halt, dump the ring, detach')
        script = out / 'dump.gdb'
        script.write_text(gdb_script(a.port))
        p = run([gdb, '-q', '-batch', '-x', script, elf], cwd=out, capture_output=True, text=True, timeout=120)
        (out / 'gdb.log').write_text(p.stdout + p.stderr)
        for line in p.stdout.splitlines():
            if line.startswith(('halted at', '$1')):
                print('   ' + line)
    finally:
        server.stop()
    ring = out / 'ring.bin'
    if not ring.is_file() or ring.stat().st_size != ring_size:
        fail('no complete dump (%s: %s bytes, expected %d), see %s' % (
            ring, ring.stat().st_size if ring.is_file() else 'missing', ring_size, out / 'gdb.log'))
    if p.returncode != 0:
        print('   GDB exit code %d, see %s' % (p.returncode, out / 'gdb.log'))
    print('   %s (%d bytes); the board is running again' % (ring, ring_size))

    say('decode')
    py = [sys.executable, '-I']
    p = run(py + [TRACE_TOOLS / 'ring2log.py', ring, '-o', out / 'events.log', '--report', out / 'ring_report.txt'])
    if p.returncode != 0:
        fail('ring2log.py failed')
    dec = [TRACE_TOOLS / 'decode.py', '-a', elf, '-I', REPO / 'trace' / 'FreeRTOS_ring.scvd', '--nm', nm]
    dec += ['--eventlist', eventlist] if eventlist else ['--no-eventlist']
    dec += [out / 'events.log', '-o', out / 'events.csv', '--summary', out / 'summary.txt',
            '--checks', out / 'checks.json', '--stable', out / 'stable.csv', '--perfetto', out / 'trace.json']
    p = run(py + dec)
    if p.returncode != 0:
        fail('decode.py failed')

    say('ring report (%s)' % (out / 'ring_report.txt'))
    text = (out / 'ring_report.txt').read_text()
    print('   ' + text.strip().replace('\n', '\n   '))
    line, bad = report_line(text)
    if line:
        print('   -> ' + line)
        if bad and any(bad):
            print('   WARNING: torn or orphan records: the ring was halted inside a record or cut by its wrap')

    if a.prove:
        say('conformance (csp_trace.py)')
        models = TRACE_TOOLS / 'formal'
        conf = out / 'conf'
        p = run(py + [TRACE_TOOLS / 'csp_trace.py', out / 'events.csv', '--stable', out / 'stable.csv',
                      '--out', conf, '--mutate', '--models', models])
        if p.returncode != 0:
            fail('csp_trace.py failed')
        if os.environ.get('PROBCLI'):
            say('proof (csp_trace.py --prove, PROBCLI=%s)' % os.environ['PROBCLI'])
            p = run(py + [TRACE_TOOLS / 'csp_trace.py', '--prove', conf, '--models', models])
            if p.returncode != 0:
                fail('csp_trace.py --prove failed')
        else:
            say('PROBCLI not set: csp_trace.py --prove skipped')

    say('done: open %s at https://ui.perfetto.dev (never use its Share button)' % (out / 'trace.json'))


if __name__ == '__main__':
    main()
