# VMProtect Dumper

Windows security research tool for unpacking VMProtect protected PE files and devirtualizing VMProtect virtualized code. It dumps EXE, DLL, OCX and CPL images from memory, finds the original entry point, rebuilds the import table and runs an offline devirtualization pipeline that recovers VM handler semantics, control flow and pseudocode from an emulated or live recorded trace.

[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/License-PolyForm%20NC%201.0.0-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%20x86%20%2F%20x64-lightgrey.svg)](#)
[![Language: C](https://img.shields.io/badge/Language-C%20%28WinAPI%29-a42e2b.svg)](#)
[![Status: Research / Educational](https://img.shields.io/badge/Status-Research%2F%20Educational-orange.svg)](#)

## Table of Contents

1. [Overview](#overview)
2. [Repository Layout](#repository-layout)
3. [Building](#building)
4. [Usage](#usage)
5. [Command-Line Options](#command-line-options)
6. [Output Files](#output-files)
7. [Devirtualization Pipeline](#devirtualization-pipeline)
8. [SMT Engine](#smt-engine)
9. [Live Capture](#live-capture)
10. [Memory Harvester](#memory-harvester)
11. [pe-sieve](#pe-sieve)
12. [DLL Targets](#dll-targets)
13. [Anti-Analysis Countermeasures](#anti-analysis-countermeasures)
14. [Testing](#testing)
15. [Limitations](#limitations)
16. [Legal and Ethical Use](#legal-and-ethical-use)
17. [License](#license)

## Overview

The source tree builds two programs.

`VMProtectDumper.exe` is the Windows tool with four subcommands. `dump` runs the target, waits for the protector to decrypt the sections, dumps the image from memory, repairs the PE headers and rebuilds the imports. `live` starts the target in a suspended state and takes four memory snapshots using external reads only. `analyze` maps the target into a libunicorn emulator, emulates it and lifts the trace. `devirt` runs the full devirtualization pipeline.

`devirt` is a standalone build of the same pipeline. Its entry point is `tests/devirt_main.c`. It builds and runs on Linux and on Windows and does not include the dumper code. Use it to reproduce an analysis offline from a saved live snapshot or a saved trace and to run the test suites.

The pipeline works in two steps. The first step runs once on Windows: VMProtect decrypts the original code at runtime, and the rolling keys of the mutation stub depend on the live loader context, so `live` captures that state through `ReadProcessMemory` with no hooks and no debugger attached. The second step runs offline as many times as needed: the emulator starts from the captured registers, stack and RIP, records the VM trace, and every stage from the VM model to the pseudocode works on that trace.

## Repository Layout

All pipeline modules sit in the repository root. The devirt entry point, the synthetic VM target, the test suites, the fuzzers, the research probes and the WinAPI shim for non-Windows builds sit in `tests/`.

```
VMProtectDumper.c     entry point of the Windows tool: subcommands, dump modes, output packaging
vmpd.h                shared dumper declarations
vmpdevirt.h           shared emulator and offline pipeline declarations
vm_devirt.h           shared declarations of the P0..P3 pipeline

hooks.c               OEP scan, inline API hooks, hook ring buffer, anti-debug neutralization
iat_rebuild.c         export catalog, IAT patching, fresh import directory
pe_parser.c           PE parsing, section dumps, full image dump, header repair
monitor.c             memory harvester, dropped-file capture, pe-sieve launch, process lists
dropper.c             dropper mode, attach and assess, wait for a named child process
dll_launcher.c        DLL host: rundll32 launch and the svchost service variant
reports.c             dump_metadata.json and resolved_imports.txt writers
zip_archive.c         ZipCrypto archive writer

smtdecoder.c          x86 and x64 instruction decoder
smtengine.c           mini emulator with a symbolic layer for IAT slot analysis
smtengine.h           SMT engine interface
smtsolver.c           CDCL SAT solver with Tseitin bit-blasting
smtsolver.h           solver interface
smt_z3.c              optional Z3 backend for the SMT engine, enabled by HAVE_Z3

vmp_image.c           on-disk PE mapper and import directory walk
vmp_env.c             fake API catalog: 58 exports with addresses and semantics
vmp_emu.c             libunicorn emulator: fake PEB, TEB, LDR, TLS, VEH, API dispatch, CPUID and RDTSC overrides
vmp_analyzer.c        section entropy and static handler table discovery
vmp_decoder.c         trace decoder: capstone when HAVE_CAPSTONE is set, otherwise smtdecoder.c
vmp_lift.c            trace lifter: classification, hot pages, handler blocks
vmp_snapshot.c        live snapshot loader, import rebuild from the live IAT, SMT cross pass
vmp_json.c            small JSON reader for sidecars and reports
vmp_live.c            native live capture: four snapshots with sidecars, Windows only
vmpdevirt.c           the analyze subcommand: offline emulation, lift, report

vm_trace.c            instruction, memory-write and control-flow recorder attached to the emulator
vm_model.c            P0: VIP, VSP, CTX and BASE register model, poly dispatch detection, rolling key
vm_handlers.c         P0: per-instance handler executions
vm_branch.c           P1.5-pre: branch inventory with proven value to successor maps
vm_recompile.c        P1: dispatch-free recompilation of the trace, step diff, native mmap execution
vm_concolic.c         P1.5: concolic forking through byte-slot patches and machine jcc flips
vm_semantics.c        P2: named handler patterns
vm_symexec.c          P2: symbolic executor, replay engine for all later stages
vm_cfg.c              P2: handler control-flow graph in JSON and dot
vm_pseudocode.c       P2.5: pseudocode for table-driven VMs, degraded per-handler listing
vm_stackbc.c          P2.5: VM-stack model for stack-carried bytecode, structural branch merge
vm_coverage.c         P2.6: .text VM-entry coverage scan
vm_loop.c             P3: loop detection with Z3-verified closed forms

vmpdevirt_wrapper.c   source of vmpdevirt.exe, a wrapper that re-executes VMProtectDumper.exe devirt

tests/devirt_main.c   entry point of the standalone devirt CLI
tests/vm_synth.c      synthetic VM target generator: mini VM with encrypted bytecode, mutation stub, branches
tests/vm_synth.h      interface of the synthetic target
tests/test_smt.c      solver checks
tests/test_small3sat.c  small 3SAT solving check
tests/test_diff.c     differential fuzzing of the solver against a reference evaluator
tests/test_engine.c   SMT engine on a synthetic PE64 dump
tests/test_vmpdevirt.c  11-check suite for the emulator, analyzer, lifter and snapshot loader
tests/test_vm_full.c  25-check end-to-end pipeline suite
tests/fuzz_vmp_image.c    fork-isolated fuzzer for the PE parser
tests/fuzz_smtdecoder.c  fork-isolated fuzzer for the SMT engine on mutated dumps
tests/research/probe_run.c      PE structure dump and offline emulation runner
tests/research/probe_env.c      logs environment reads made by the emulated target
tests/research/probe_decrypt.c  compares section contents before and after emulation
tests/research/trace_tail.c     prints the last instructions of a saved trace with capstone
tests/shim/windows.h   minimal WinAPI shim so the pipeline compiles on Linux
tests/shim/tlhelp32.h  part of the shim
```

There is no Makefile. Every target is built with one gcc command, see the next section.

## Building

### Dependencies

| Library | Required | Used for | Build flag |
|---|---|---|---|
| libunicorn 2.x | yes | emulation of the target image | `VMP_UNICORN`, set automatically when the header is found |
| Z3 | yes | symbolic execution, concolic forking, loop proofs, rolling key proofs | `HAVE_Z3` |
| capstone 5 | no | trace decoding in `vmp_decoder.c` and `trace_tail` | `HAVE_CAPSTONE` |
| gcc | yes at run time | the pseudocode validation step compiles the generated C with `gcc` | none |

Z3 is a hard requirement for every target that includes `vm_symexec.c`: the file does not compile without `HAVE_Z3`. libunicorn is a hard requirement for the full devirt build: the no-unicorn stubs in `vmp_emu.c` and `vm_trace.c` do not cover `vmp_emu_run_ctx`, `vmp_emu_run_args` and `vmtr_note_run`, so the link fails. Without capstone the build still works and `vmp_decoder.c` falls back to the repository decoder `smtdecoder.c`.

On Debian or Ubuntu:

```bash
sudo apt install build-essential libunicorn-dev libz3-dev libcapstone-dev
```

On MSYS2 for the Windows build. The packages come from the ucrt64 environment, which is also the environment for the build commands below:

```bash
pacman -S mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-unicorn mingw-w64-ucrt-x86_64-z3 mingw-w64-ucrt-x86_64-capstone
```

Without root rights the same libraries come from Python wheels:

```bash
pip install --target "$HOME/vmp-deps" unicorn z3-solver capstone
# the capstone wheel ships libcapstone.so with SONAME libcapstone.so.5 but no file of that name
ln -s libcapstone.so "$HOME/vmp-deps/capstone/lib/libcapstone.so.5"
```

The wheel layout gives the include directories `$DEPS/unicorn/include`, `$DEPS/z3/include` and `$DEPS/capstone/include`, and the library directories `$DEPS/unicorn/lib`, `$DEPS/z3/lib` and `$DEPS/capstone/lib`.

### Devirt Build

The devirt CLI lives in `tests/devirt_main.c` and includes `vm_devirt.h` and `vm_synth.h`, so it is always compiled from the repository root together with the root modules. The full build with every stage enabled compiles the entry point, the synthetic target generator and all pipeline modules `vm_*.c`, `vmp_*.c` and `smt*.c`:

```bash
cd VMProtectDumper
DEFS="-D_GNU_SOURCE -DDEVIRT_STANDALONE -DHAVE_Z3 -DVMP_UNICORN -DHAVE_CAPSTONE"
gcc -O2 $DEFS -I. -Itests -Itests/shim \
    tests/devirt_main.c tests/vm_synth.c vm_*.c vmp_*.c smt*.c \
    -lunicorn -lz3 -lcapstone -lm -lpthread -o devirt
```

With the wheel layout add the include and library directories:

```bash
DEPS="$HOME/vmp-deps"
gcc -O2 $DEFS -I. -Itests -Itests/shim -I$DEPS/unicorn/include -I$DEPS/z3/include -I$DEPS/capstone/include \
    tests/devirt_main.c tests/vm_synth.c vm_*.c vmp_*.c smt*.c \
    -L$DEPS/unicorn/lib -lunicorn -L$DEPS/z3/lib -lz3 -L$DEPS/capstone/lib -lcapstone -lm -lpthread \
    -Wl,-rpath,$DEPS/z3/lib -Wl,-rpath,$DEPS/capstone/lib -o devirt
```

The wheel ships `libunicorn.a`, so unicorn is linked statically there.

What each define does:

| Define | Effect |
|---|---|
| `DEVIRT_STANDALONE` | gives `tests/devirt_main.c` its own `main` that calls `devirt_cli_main`. Without it the file only provides `devirt_cli_main` for linking into `VMProtectDumper.exe` |
| `HAVE_Z3` | enables the Z3 code in `vm_symexec.c`, `vm_concolic.c`, `vm_loop.c` and `smt_z3.c`. Mandatory |
| `VMP_UNICORN` | enables the emulator in `vmp_emu.c`, `vm_trace.c`, `vm_recompile.c` and `vm_concolic.c`. `vmpdevirt.h` sets it when `unicorn/unicorn.h` is found, passing it explicitly keeps the build reproducible |
| `HAVE_CAPSTONE` | enables capstone in `vmp_decoder.c`. Optional |
| `_GNU_SOURCE` | needed on Linux only: `vm_recompile.c` reads `REG_RIP` from the ucontext in its native crash handler |

Do not define `DEVIRT_LINKED` for the standalone build. That flag is for the Windows single-binary build and tells `tests/devirt_main.c` not to define the globals that the dumper objects already define.

Check the build:

```bash
./devirt --synthetic --out=/tmp/devirt_synth
```

This builds the synthetic VM target, runs every stage and validates the pseudocode by compiling and executing it. On Linux the synthetic target is written to `/tmp/vm_synth_target.exe`.

### Windows Build

`VMProtectDumper.exe` is one binary with all four subcommands. Run the commands in the UCRT64 shell of MSYS2. The devirt entry point is linked in with `DEVIRT_LINKED` so that the dumper objects stay the only definition of the shared globals. `vmpdevirt_wrapper.c` is excluded because it has its own `main`.

```bash
cd VMProtectDumper
SRC=$(ls *.c | grep -v vmpdevirt_wrapper.c)
x86_64-w64-mingw32-gcc -O2 -s -I. -Itests \
    -DDEVIRT_LINKED -DHAVE_Z3 -DVMP_UNICORN -DHAVE_CAPSTONE \
    $SRC tests/devirt_main.c tests/vm_synth.c \
    -lunicorn -lz3 -lcapstone -lm -Wl,--stack,0x10000000 -o VMProtectDumper.exe
x86_64-w64-mingw32-gcc -O2 -s -o vmpdevirt.exe vmpdevirt_wrapper.c
```

Keep `libunicorn.dll`, `libz3.dll` and `libcapstone.dll` next to the executables. The 256 MB stack reserve is set because the SMT engine allocates multi-megabyte frames.

`vmpdevirt.exe` is a compatibility wrapper. It re-executes `VMProtectDumper.exe devirt` with the same arguments and forwards the exit code, so existing scripts keep working. The two executables must stay in the same directory.

A 32-bit host build with `i686-w64-mingw32-gcc` compiles the dumper sources and can attach to 32-bit targets only.

### Tests, Fuzzers and Probes

All commands run from the repository root. With the wheel layout add the `-I` and `-L` flags from the devirt build.

```bash
DEFS="-D_GNU_SOURCE -DHAVE_Z3 -DVMP_UNICORN -DHAVE_CAPSTONE"
FULL="-D_GNU_SOURCE -DDEVIRT_STANDALONE -DHAVE_Z3 -DVMP_UNICORN -DHAVE_CAPSTONE"
INC="-I. -Itests -Itests/shim"
LIBS="-lunicorn -lz3 -lcapstone -lm -lpthread"

gcc -O2 $DEFS $INC tests/test_smt.c smtsolver.c -o test_smt
gcc -O2 $DEFS $INC tests/test_small3sat.c smtsolver.c -o test_small3sat
gcc -O2 $DEFS $INC tests/test_diff.c smtsolver.c -o test_diff
gcc -O2 $DEFS $INC tests/test_engine.c smtengine.c smtdecoder.c smtsolver.c -lm -o test_engine
gcc -O2 $FULL $INC tests/test_vmpdevirt.c tests/vm_synth.c vmp_live.c vmpdevirt.c vm_*.c vmp_*.c smt*.c $LIBS -o test_vmpdevirt
gcc -O2 $FULL $INC tests/test_vm_full.c tests/vm_synth.c vm_*.c vmp_*.c smt*.c $LIBS -o test_vm_full

gcc -O2 $INC tests/fuzz_vmp_image.c vmp_image.c vmp_json.c -o fuzz_vmp_image
gcc -O2 $INC tests/fuzz_smtdecoder.c smtengine.c smtdecoder.c smtsolver.c -lm -o fuzz_smtdecoder

gcc -O2 $FULL $INC tests/research/probe_run.c tests/vm_synth.c vm_*.c vmp_*.c smt*.c $LIBS -o probe_run
gcc -O2 $FULL $INC tests/research/trace_tail.c vm_*.c vmp_*.c smt*.c $LIBS -o trace_tail
```

`probe_env.c` and `probe_decrypt.c` build like `probe_run.c` with the source name replaced. `trace_tail` needs capstone and the full pipeline because it loads traces through `vm_trace.c`.

Build matrix:

| Target | Sources beyond the pipeline | Defines |
|---|---|---|
| `devirt` | `tests/devirt_main.c tests/vm_synth.c` | `DEVIRT_STANDALONE HAVE_Z3 VMP_UNICORN HAVE_CAPSTONE` |
| `VMProtectDumper.exe` | every root `.c` except the wrapper, plus `tests/devirt_main.c tests/vm_synth.c` | `DEVIRT_LINKED HAVE_Z3 VMP_UNICORN HAVE_CAPSTONE` |
| `vmpdevirt.exe` | `vmpdevirt_wrapper.c` | none |
| `test_vmpdevirt` | `tests/test_vmpdevirt.c tests/vm_synth.c vmp_live.c vmpdevirt.c` | same as `devirt` |
| `test_vm_full` | `tests/test_vm_full.c tests/vm_synth.c` | same as `devirt` |
| `test_smt`, `test_small3sat`, `test_diff` | `smtsolver.c` only | none |
| `test_engine` | `smtengine.c smtdecoder.c smtsolver.c` | none |
| `fuzz_vmp_image` | `vmp_image.c vmp_json.c` | none |
| `fuzz_smtdecoder` | `smtengine.c smtdecoder.c smtsolver.c` | none |
| `probe_run`, `probe_env`, `probe_decrypt` | `tests/research/<name>.c tests/vm_synth.c` | same as `devirt` |
| `trace_tail` | `tests/research/trace_tail.c` | same as `devirt` |

## Usage

### VMProtectDumper.exe

```
VMProtectDumper.exe <subcommand> <target> [options]
  dump <target.exe|target.dll>   classic dumping: monitor, dropper, DLL host, wait-for
  live <target.exe>              live capture: suspended start and four snapshots
  analyze <target.exe>           offline emulation and trace lift
  devirt <target.exe>            full P0..P3 devirtualization pipeline
  help                           usage
```

The legacy form `VMProtectDumper.exe target.exe [options]` still works: a bare target runs the `dump` path, `--devirt` selects `analyze` and `--live-capture` selects `live`. Drag and drop of a protected PE onto the executable also runs the `dump` path.

### devirt

Offline run on a file from disk:

```
devirt target.exe --out=devirt_target
```

Live capture on Windows, then offline analysis of the decrypted state:

```
VMProtectDumper.exe live target.exe --no-pause
devirt target.exe --live-dump vmp_live_target.exe/dump_t3_final.bin --live-entry=0xCC10 ^
    --max-steps=2000000 --rec-insns=600000 --rec-writes=1200000 --rec-ctrl=300000 ^
    --pseudo-degraded --save-trace
```

With the sidecar next to the dump the offline run needs nothing else: `stack_t3_final.bin` is found by name, seeded at its captured address, and the captured registers and RIP are applied. `--live-entry=RVA` overrides the captured RIP. The snapshot is mapped at the ASLR base recorded in the sidecar because the relocated pointers inside the VM sections resolve only there. `--save-trace` writes `trace.bin`, and `--trace=trace.bin` replays the run later without the dump.

### Poly Dispatch

Some VMProtect ultra builds carry the next handler address in a random register per chain and keep the whole bytecode context on the machine stack, with no handler table and no fixed VIP register. `vm_model.c` detects this shape as `VIP=poly` with `VSP=rsp` and switches the later stages to trace chaining. Handler extraction, branch inventory, symbolic semantics, CFG, recompilation, rolling key extraction, concolic forking and the VM-stack pseudocode all run in that mode.

## Command-Line Options

Options of `dump`, `live` and `analyze`:

| Option | Effect |
|---|---|
| `--dll-export=Name` | export to call for DLL targets, default `DllRegisterServer`, `#N` for an ordinal |
| `--wait-for=Name` | wait for a child process with this name, attach and dump it |
| `--dropper-timeout=N` | dropper mode timeout in seconds, 5 to 300, default 60 |
| `--force-direct` | skip the packer check and use direct monitor mode |
| `--force-dropper` | force dropper mode even if the target looks unpacked |
| `--kill-vmtools` | kill VMware and VirtualBox guest tools, breaks shared folders |
| `--no-pause` | exit without the final press Enter prompt |
| `--no-harvest` | disable the memory harvester |
| `--no-smt` | disable the post-dump SMT engine |
| `--no-hooks` | disable inline API hooks, read-based IAT rebuild and SMT engine stay active |
| `--no-antidebug` | do not neutralize anti-debug checks |
| `--pesieve-path=PATH` | explicit pe-sieve path |
| `--zip-password=PW` | ZipCrypto-encrypt the output archive, without it the archive is plain |
| `--out=DIR` | output directory for `analyze`, default `vmp_dump_<sample>` next to the sample |
| `--live-dump=FILE` | load a live snapshot image into the emulator |
| `--sidecar=FILE` | JSON sidecar of the live snapshot |
| `--live-stack=FILE` | seed the emulator stack from a captured stack dump |
| `--live-stack-base=VA` | base address of the stack dump, default from the sidecar |
| `--live-entry=RVA` | entry RVA for snapshot emulation |
| `--max-steps=N` | emulation instruction budget, default 50000000 |
| `--warmup-ms=N` | live mode warmup before snapshot 2, default 1500 |
| `--decrypt-timeout-ms=N` | live mode wait for the `.text` decrypt, default 20000 |
| `--settle-ms=N` | live mode settle time before the final snapshot, default 4000 |
| `--poll-ms=N` | live mode decrypt poll interval, default 200 |
| `--keep-running` | live mode: leave the target process alive |

Options of `devirt`:

| Option | Effect |
|---|---|
| `--synthetic` | build the synthetic VM target and run the full pipeline on it |
| `--out=DIR` | output directory, default `devirt_<sample>` on Windows and `/tmp/devirt_<sample>` on Linux |
| `--save-trace` | save the recorded trace to `trace.bin` |
| `--trace=FILE` | replay a saved trace instead of emulating |
| `--max-steps=N` | emulation instruction budget, default 300000 |
| `--timeout=N` | emulation wall-clock limit in seconds, default 600 |
| `--live-dump=FILE` | load a live snapshot image |
| `--sidecar=FILE` | JSON sidecar of the snapshot |
| `--live-stack=FILE` | stack dump to seed |
| `--live-stack-base=VA` | base address of the stack dump |
| `--live-entry=RVA` | start at this RVA of the image |
| `--live-args=R1,R2,R3,R4` | entry values of rcx, rdx, r8 and r9 |
| `--live-flags=0x202` | entry EFLAGS value |
| `--branch-inventory` | build `branch_inventory.json` and stop |
| `--pseudo-degraded` | also emit `devirtualized_pseudocode_partial.c` |
| `--concolic-forks=N` | fork budget, default 32 |
| `--concolic-depth=N` | fork depth, default 4 |
| `--concolic-timeout=S` | concolic wall-clock budget in seconds, default 60 |
| `--concolic-budget=N` | per-fork instruction budget, default 400000 |
| `--rec-insns=N` | recorder cap for instructions, default 4000000 |
| `--rec-writes=N` | recorder cap for memory writes, default 4000000 |
| `--rec-ctrl=N` | recorder cap for control-flow records, default 1000000 |
| `--vm-entries=0/1` | P2.6 `.text` VM-entry coverage, default on |
| `--vm-entries-max=N` | cap on unique entry targets emulated, default 4096 |
| `--vm-entries-steps=N` | per-entry instruction budget, default 200000 |
| `--vm-entries-batch=N` | entries per validation batch, default 48 |

## Output Files

```
vmp_dump_<sample>/            dump and analyze output
  <sample>_dumped.bin         full PE dump with repaired headers, rename to .exe for IDA
  <sample>_0x*.bin            per-section dumps
  resolved_imports.txt        IAT reconstruction with slot RVAs
  dump_metadata.json          PE structure, sections, data directories, TLS callbacks, IAT slots
  repair_summary.json         OEP and IAT repair results
  extracted_strings.txt       strings from process memory
  harvest_report.txt          harvester timeline
  region_<addr>_<n>.bin       dynamically allocated executable regions
  dropper_mode_info.txt       which dump mode ran and why
  pesieve_out/                pe-sieve results when pe-sieve was found
  smt_trace.txt               SMT engine instruction trace
  smt_iat.json                per-slot SMT verdicts
  smt_queries.smt2            SMT2 queries emitted during the run
  smt_handlers.txt            suspected VM dispatcher handlers
  report.json                 analyze report: stop reason, instructions, API calls, registers
  memory_dump.bin             emulator memory image
  imports_rebuilt.bin         snapshot with a fresh import directory rebuilt from the live IAT
  devirtualized_trace.txt     lifted trace in pseudocode form
  lift_summary.json           instruction classes, hot pages, handler blocks
<sample>.dat                  archive of the output directory, rename to .zip

devirt_<sample>/              devirt output
  trace.bin                   saved linear trace, written by --save-trace
  out/vm_model.json           P0 model: registers, dispatch statistics, rolling key
  out/handler_executions.json P0 per-instance handler executions
  out/branch_inventory.json   proven value to successor maps of multi-successor handlers
  out/handler_semantics.json  P2 named patterns per handler
  out/handler_cfg.json        P2 handler CFG
  out/handler_cfg.dot         P2 handler CFG for graphviz
  out/recompiled_trace.bin    P1 dispatch-free recompiled x64 block
  out/recompile_diff.json     P1 step diff against the original run
  out/recompiled_native.json  P1 native mmap execution result
  out/concolic_coverage.json  P1.5 forks, applied patches, coverage before and after
  out/devirtualized_pseudocode.c         P2.5 pseudocode
  out/pseudocode_validation.json         P2.5 validation verdict
  out/pseudocode_diff.txt                P2.5 step-by-step diff
  out/pseudocode_expected_assigns.txt    P2.5 reference assignments
  out/devirtualized_pseudocode_entries.c P2.6 per-entry listings of .text VM entries
  out/vm_entries.json                    P2.6 per-entry coverage account
  out/devirtualized_pseudocode_partial.c P2.5 degraded per-handler listing, written by --pseudo-degraded
  out/loop_summaries.json      P3 loop candidates
  out/rolling_key_outputs.json P0.5 rolling-key transforms

vmp_live_<sample>/            live capture output
  dump_t0_suspended.bin       snapshot before the first thread runs
  dump_t1_warm.bin            snapshot after warmup
  dump_t2_text.bin            snapshot when .text has been decrypted
  dump_t3_final.bin           final snapshot with the resolved IAT
  stack_t*.bin                main thread stack region per snapshot
  dump_*.sidecar.json         modules, IAT bytes, handler-table bytes, stack bounds, registers
```

## Devirtualization Pipeline

Every stage runs offline on a trace recorded by the emulator or loaded from a saved trace. The order below is the order in which `devirt` runs the stages.

**P0, VM model, `vm_model.c`.** Builds the VIP, VSP, CTX and BASE register model from the dispatch stream, predicts every next handler address and scores the prediction rate. On the synthetic target the rate is 1.0000 over 359 dispatches. On a polymorphic build the model detects the stack-carried dispatch shape and switches to trace chaining.

**P0, handler executions, `vm_handlers.c`.** Splits the trace into handler executions between computed jumps and extracts per-instance entry and exit register sets, VIP and VSP deltas and memory-write windows.

**P1.5-pre, branch inventory, `vm_branch.c`.** For every handler whose successor varies across executions, proves which observable input steers the successor: a VM stack byte slot or EFLAGS. The result is a value to successor map with the write occurrence needed to reproduce the flip.

**P2, handler semantics, `vm_semantics.c`.** Names every handler pattern: PUSH_IMM32, PUSH_CTX, POP_CTX, the arithmetic and logic operations, VM_LOAD8, VM_STORE64, VM_CMP, VM_BRANCH_NE, VM_BRANCH_LT, VM_BRANCH_JMP, VM_VCALL, ADD_VSP, VMEXIT, plus the poly-mode classes READ_REG, SET_REG and VM_MULTI. Arithmetic is decided from several handler instances and never from one concrete example, and every pattern is cross-checked against the trace deltas.

**P2, symbolic execution, `vm_symexec.c`.** The symbolic executor over Z3 with symbolic memory and canonical jump expressions. It is also the replay engine used by every later stage.

**P2, handler CFG, `vm_cfg.c`.** The handler control-flow graph in JSON and dot with trace and concolic edge provenance.

**P1, recompilation, `vm_recompile.c`.** Eliminates the dispatch loop and recompiles the executed trace into a standalone x64 block with RIP-relative fixups. Verification is a step diff against the original VM run and native execution through mmap. On the synthetic target both pass with an identical diff.

**P1.5, concolic forking, `vm_concolic.c`.** On table-driven VMs it forks the input constraints through the branch handlers with Z3. On polymorphic builds it uses two mechanisms ranked by what the trace proves. Byte-slot patches rewrite the condition slot of a proven branch to its other recorded value. Machine jcc flips re-run the snapshot, locate the real conditional jump inside a recorded handler instance and steer EFLAGS so that it goes the other way. Every fork trace is saved and merged into the semantics and the CFG.

**P2.5, pseudocode, `vm_pseudocode.c` and `vm_stackbc.c`.** On table-driven VMs the pseudocode comes from a static bytecode decode over the handler table with structured output: loops from back edges and if and else from two-way branches. On stack-carried builds there is no static bytecode stream, so the VM-stack model in `vm_stackbc.c` reconstructs the program from the recorded chain. Every handler execution is replayed symbolically, mapped to a stack-machine operation and mirrored on a symbolic operand stack that is checked after every operation. Repeated handler periods become for and while loops. Where a concolic fork proved the other side of a branch, the fork trace is aligned against the linear trace and spliced in as a real if and else with both sides recorded. The generated C is compiled with gcc, executed with the same VM input and compared step by step against the emulated run.

**P2.6, VM-entry coverage, `vm_coverage.c`.** Scans the decrypted `.text` of a live snapshot for every call or jmp whose target lands in an executable section outside `.text`, emulates each unique target from the same snapshot and environment, deduplicates the chains, lists them per entry and validates them in batches. It runs on live polymorphic snapshots and is skipped otherwise.

**P3, loops, `vm_loop.c`.** Detects loops in the trace and verifies closed-form induction summaries with Z3 where a single-operation recurrence exists. Loops without such a recurrence are reported as not summarizable.

**P0.5, rolling key, `vm_model.c` and `vm_loop.c`.** Extracts the per-handler transforms of the dispatch key and proves their closed forms with Z3.

**`vm_trace.c`** is the recorder under all stages. It attaches to the emulator, records instructions, memory writes and control-flow transfers into capped arrays and saves them in the trace format used by `--save-trace` and `--trace`.

### Results on a Real Sample

The pipeline was run on a real VMProtect 3.x ultra sample, a 45 MB x64 image with 14 sections, 11 of which have `RawSize=0`. The sample and its dumps are not part of the repository. Numbers from that run:

- P0: 19706 dispatches over 256 unique handlers and 5947 handler instances in a two million instruction run.
- P1.5-pre: 51 multi-successor handlers, 14 proven branch conditions.
- P0.5: 16 rolling-key transforms, all 16 verified by Z3.
- P1.5: 48 forks executed, 867 new blocks and 4 new handlers reached.
- P2: 245 of 256 handlers carry a named pattern, 237 of them agree with the trace.
- P2.5: 8 fork chains merged into 6 structural if and else sites. Validation compared 5725 register states on both sides of every merged branch with 0 mismatches.
- P2.6: 479 call sites resolved to 364 unique VM entry targets. All 364 were emulated, 8 formed a VM chain, 8 were listed and 4 validated with 0 mismatches.

The emulator run on the sample has small run-to-run variation because the mutation layer steers a few branches from timing-derived values. Stage counts shift by a few percent between runs while the pass or fail verdicts stay the same.

## SMT Engine

The post-dump engine of `dump` and `analyze` is a self-contained symbolic analysis stack with three parts and an optional Z3 backend.

`smtdecoder.c` is an x86 and x64 length and mnemonic decoder. It covers the instruction subset an unpacking stub needs: ALU operations, MOV and its extensions, LEA, stack operations, calls and returns, conditional jumps and sets, CMOV, shifts and rotates, bit tests and scans, multiplication and division, RDTSC, REP string operations, LOOP forms and a subset of SSE loads, stores and XOR. Unsupported encodings abort with a reason string.

`smtengine.c` is a mini emulator with lazily zero-filled pages, a fake TEB and PEB, fake RDTSC, an XMM register file and a symbolic layer. General registers are mirrored by bit-vector expressions, every conditional branch appends a path constraint, and the engine periodically asks the solver whether the other direction of a branch is feasible, whether the current path is still satisfiable and what the final register values are. Queries are also written to `smt_queries.smt2` in QF_BV form for cross-checking with an external solver.

`smtsolver.c` is a CDCL SAT solver with Tseitin bit-blasting, two-watched-literal propagation, an activity-based decision heuristic, clause learning from conflicts and non-chronological backtracking. The built-in bit-blaster covers addition, subtraction, multiplication, the bitwise operations, shifts, rotates, zero and sign extension, extraction, concatenation, ITE and comparisons.

`smt_z3.c` is the Z3 backend. When the build has `HAVE_Z3` the engine solves through Z3, otherwise it uses the built-in solver.

For every suspicious IAT slot the engine decodes and executes the code the slot points to. A slot is reported as resolved when the stub returns or points to a cataloged API, as already real when the slot holds a real address, and as unresolved with the exact reason otherwise. Traces go to `smt_trace.txt` and per-slot results to `smt_iat.json`.

Limits: the emulator covers the unpacking-stub opcode subset and not the whole ISA. AVX, MMX, x87 and several SSE arithmetic forms abort with a message. The built-in solver handles thousands of constraints per query and not hundreds of thousands. Symbolic tracking falls back to concrete execution when the node budget is exceeded, and the fallback is logged.

## Live Capture

The native live mode runs on Windows only. It starts the target with `CREATE_SUSPENDED` and uses `ReadProcessMemory`, `VirtualQueryEx`, `SuspendThread`, `GetThreadContext` and `ResumeThread` for everything else. No inline hook is written into the target and no debugger is attached.

Four snapshots are taken: `t0_suspended` before the first thread runs, `t1_warm` after warmup, `t2_text` when `.text` has been decrypted and `t3_final` after the IAT has been resolved. The main thread is parked while memory is read, so every snapshot is coherent. Each snapshot is a full `SizeOfImage` memory image plus the main thread stack region, with a JSON sidecar holding the module list, IAT bytes, handler-table bytes, stack bounds and the full register set.

The image base is resolved from `PEB.ImageBaseAddress` through `NtQueryInformationProcess`, which the kernel fills at process creation and which is valid for a suspended process. `EnumProcessModulesEx` cannot be used for the first snapshot because the loader has not built the module list yet. The lookup order is the PEB, the 32-bit PEB for WOW64, the PSAPI module list and a `VirtualQueryEx` scan for the lowest `MEM_IMAGE` region. Every candidate is validated against the MZ and PE signatures. A target that exits before the last snapshot is reported and the earlier snapshots are kept.

## Memory Harvester

The harvester snapshots the PE image region every 10 seconds, logs new, changed and disappeared executable regions to `harvest_report.txt` and dumps regions that appear at runtime as `region_<addr>_<n>.bin`. A behavioral trigger fires after new-file activity in the watched user directories: Desktop, TEMP, `%APPDATA%`, `%LOCALAPPDATA%` and `%PROGRAMDATA%`. Dropped documents and PE files are captured.

## pe-sieve

pe-sieve is optional. Without it the rest of the pipeline is unaffected. The tool looks for `C:\Tools\pe-sieve64.exe` or `C:\Tools\pe-sieve32.exe`, picking the one that matches the target architecture first, or takes an explicit path with `--pesieve-path`. When found it runs a scan against the live target after the dump and copies the results into `pesieve_out/`.

## DLL Targets

A DLL target is loaded through a host process. The default host is `rundll32.exe` with the chosen export. When the export is `ServiceMain` or `SvcMain`, `dll_launcher.c` registers a temporary service and starts it through `svchost.exe` so that the DLL loads in a service context. `--dll-export=Name` selects the export and `--dll-export=#1` selects an ordinal.

## Anti-Analysis Countermeasures

In the live process:

- PEB `BeingDebugged` and `NtGlobalFlag` are cleared in the native and the WOW64 PEB.
- Debug privileges are acquired before attach.
- `IsDebuggerPresent` and `CheckRemoteDebuggerPresent` are neutralized.
- The kill list for known monitor processes is used only with `--kill-vmtools`.

In the emulator:

- Fake PEB, TEB, LDR and GS base with `BeingDebugged=0` and `NtGlobalFlag=0`, a full three-entry module list and a TLS array.
- CPUID override for the full leaf set with a GenuineIntel Haswell profile.
- RDTSC and RDTSCP override with a monotonic counter and per-call jitter.
- `KUSER_SHARED_DATA` at `0x7FFE0000` mapped and filled with fixed plausible values.
- Fake `ntdll.dll` and `kernel32.dll` images with real export directories whose entries point at the API stubs. PEB to LDR walks and manual export parsing resolve through the same dispatch.
- API dispatch: GetProcAddress returns a stub for a requested name, heap allocation hands out a bump-allocated heap, VirtualAlloc commits mapped regions, exit APIs stop emulation.
- VEH model: `AddVectoredExceptionHandler` registrations are tracked, and an access violation or illegal instruction builds a full exception record and context and transfers control to the newest handler. `EXCEPTION_CONTINUE_EXECUTION` restores the possibly patched context including RIP and resumes.

## Testing

The test suites build and run natively on Linux with the commands from the build section. Results of a current run:

| Binary | Checks | Result |
|---|---|---|
| `test_smt` | 20 | all pass |
| `test_small3sat` | small 3SAT instances | all pass |
| `test_engine` | synthetic PE64 dump with 8 IAT slots, SSE, rep movsq, 64-iteration loop, branch constraint, final model | pass |
| `test_vmpdevirt` | 11 | 11 pass |
| `test_vm_full` | 25 | 25 pass |
| `devirt --synthetic` | full P0..P3 run on the synthetic target | pseudocode semantically equivalent |

`test_diff` is a long differential fuzzing run of the solver and takes a long time to finish.

`test_vmpdevirt` builds a synthetic target that mirrors the structure of a real sample: 14 sections with 11 empty on disk, a high-entropy VM section, a handler table, a TLS callback and a mutation stub from the entry point. It checks the PE mapper, the IAT fill, the clean PEB, unicorn execution, section detection by entropy, handler table extraction, emulation from the entry point, the lifter, snapshot loading, the transfer to the original code and the live sidecar format.

`test_vm_full` runs the whole pipeline on the synthetic target: VM model, handler instances, semantics, CFG, recompilation with step diff and native execution, one concolic fork, pseudocode compiled and executed with zero mismatches, a structured loop, if and else and a call in the output, and the loop scan.

Fuzzers run each mutated input in a forked child and save crashing inputs as `crash_*.bin`. The seed must be between 16 bytes and 1 MB:

```
./fuzz_vmp_image --selfmut seed.bin 20000
./fuzz_smtdecoder --selfmut seed.bin 20000
```

The research probes in `tests/research/` take a PE file or a saved trace as input. `probe_run` prints the PE structure, sections with entropy, the VM sections, the handler table and the imports, and with the extra argument `emu` runs the emulation. `probe_env` logs every environment read the emulated target performs. `probe_decrypt` compares section contents before and after emulation. `trace_tail` prints the last instructions and control-flow records of a saved `trace.bin`.

## Limitations

- Purely offline emulation does not reach the original entry point on the real ultra sample. It stops inside the mutation stub because the rolling key of the stub depends on live loader state and on flags whose behavior differs between real hardware and emulation. The working path is one live capture on Windows followed by offline analysis of the snapshot.
- Recompiled output is a recording of one execution and not a rebuildable binary. A whole-program recompiler for VMProtect 3.x ultra with both sides of every branch re-emitted is an open research task.
- The pseudocode is a deterministic replay of the recorded execution. Native call results and memory loads are pinned to their recorded values, validity ends at the recorded prefix, and branches inside loop bodies stay unrolled.
- On the polymorphic build, branch conditions are pinned to the recorded flag values instead of operand-level predicates, because the condition slots carry selector bytes encrypted with the rolling key.
- Recompilation on the polymorphic build reports mismatches at the first block and skips native execution, because the recompiled blocks address a VM stack that has no fixed address.
- Rolling keys are not derived symbolically.
- Import resolution works from live snapshots. Purely offline the protector stops before the resolve stage and the fake IAT serves emulation only.
- The emulator stops with a recorded reason when execution calls a real address outside the mapped image.
- The inline API hooks work on native x64 targets only. WOW64 targets are dumped through the read-based IAT rebuild.
- The lifter and the decoder cover an x64 subset. AVX, MMX and x87 fall into the other class.
- `resolve_iat_thunks` processes at most 512 slots per IAT region and prints a notice when it truncates.
- The archive uses ZipCrypto and not AES-256.
- Targets are Windows 7 and newer, x86 and x64. There is no arm64 support.

## Legal and Ethical Use

This tool is for malware analysis, CTF, software interoperability research and authorized reverse engineering only. You are responsible for complying with the law in your jurisdiction and with the licenses of any software you analyze. Do not use it to violate licensing terms or distribute cracked software.

## License

PolyForm Noncommercial 1.0.0, see [LICENSE](LICENSE).

[@hackerebanatik](https://t.me/hackerebanatik)
