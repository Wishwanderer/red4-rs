# Reverse engineering notes: cls-red4.dll v21.11.08 rev.1

## Binary

* PE32 DLL, MSVC, image base `0x10000000`, static CRT, imports KERNEL32 only.
* Single export `ClsMain` at RVA `0x232a0`. It handles `CLS_COMPRESS` (3) and
  `CLS_DECOMPRESS` (4) and returns `-2` for every other operation, including `CLS_INIT`.
* RTTI class names: `red4`, `cls_core`, `cls_core2`, `io::stream`, `io::i_stream`,
  `io::cls_stream`. PDB path: `Z:\cls-red4\Release\cls-red4.pdb`.
* xxHash64 routines are linked in but not used on the data path.

Tools used: Ghidra 12.2 (headless, decompile-all script), capstone for spot disassembly,
and the oracle harness below for dynamic checks.

## Key routines (VA)

| address | role |
|---------|------|
| `100232a0` | `ClsMain`: builds the `red4` object, parses params, runs pack/unpack |
| `10009310` | object constructor (reads current directory for `cls.ini`) |
| `10008900` | parameter string parsing (`:`-separated, prefix keys) |
| `10008720` | `cls.ini` lookup: `[red4] ThreadCount` |
| `1000a3c0` | applies `t` / `ThreadCount` / `ms` (`%d%s` + k/m/g suffix) |
| `1000a8a0` | main loop: REFX header, 8 MiB buffered scan, 1 KiB lookahead |
| `1000a610` | RDLX detection and chunk table walk |
| `10023470` | pack worker: XMem stream decode (32 KiB output steps) |
| `100234c0` | unpack worker: `XMemCompress` (window 0x20000, partition 0x80000) |
| `10007e70`/`10007f50` | ordered output queue; a writer thread performs the callbacks |

Statically linked XMem entry points (stdcall, HRESULT):

| RVA | function |
|-----|----------|
| `0x11aa` | XMemCreateCompressionContext |
| `0x113a` | XMemCompress |
| `0x1186` | XMemDestroyCompressionContext |
| `0x10d3` | XMemCreateDecompressionContext |
| `0x1037` | XMemDecompressStream |
| `0x101f` | XMemResetDecompressionContext |
| `0x10af` | XMemDestroyDecompressionContext |

Encoder internals: `10002c86` (optimal parser), `100036a8` (match finder),
`10003926` / `10003a53` (tree insert / remove), `10006172` + `10005eea` (block split),
`10002925` (block output), `10003ae9` (pretree coding), `10006676` / `1000656f` / `100063f8`
(Huffman build), `100018ec` (frame writer). The port in `crates/lzx/src/encode.rs` follows
these routines one to one. Several of them take register arguments (EAX/ECX/EDX/ESI/EDI)
that the decompiler dropped; those were recovered from the call sites.

The encoder port was derived only from this binary's disassembly and decompilation. No
third-party copies of the encoder source were used.

## Parameter behaviour (observed)

| string | effect |
|--------|--------|
| `t4` | 4 threads (no effect on output) |
| `ms100`, `ms=100`, `ms 100`, `ms+5` | min size 100 / 100 / 100 / 5 |
| `ms64k`, `ms64kb`, `ms64K` | 65536 (`g`/`gb`, `m`/`mb`, `k`/`kb`, any case) |
| `ms12k3`, `ms1.5k` | 12, 1 (unknown suffix means ×1) |
| `ms-100` | 0xFFFFFF9C (nothing will match) |
| `ms`, `ms0`, `msx`, `ms=0x10` | `ClsMain` returns -15 |
| `MS100`, `foo`, `red4` | ignored (keys are case sensitive) |
| repeated keys | the last one wins |

If `cls.ini` exists in the current directory, `[red4] ThreadCount` overrides `t`. In the
original, the default `"1"` applies even when only the key is missing. The port uses the
key only when it is present.

## Host interaction

FreeArc returns `-9` (`NO_MORE_DATA_REQUIRED`) from the write callback once it has all the
output of a block. The original ignores write results in its writer thread. The port
treats `-9` as a successful end and passes any other negative host code back unchanged.

## Differential testing

`crates/oracle` is a 32-bit host that loads the original DLL and calls the XMem functions
above or `ClsMain`. `crates/difftest` (64-bit) drives it over a pipe:

```sh
cargo build --release -p red4-oracle --target i686-pc-windows-msvc
cargo build --release -p red4-difftest
set RED4_ORACLE_DLL=path\to\cls-red4.dll
red4-difftest lzx target\i686-pc-windows-msvc\release\red4-oracle.exe 2000 1 [corpus files]
red4-difftest cls target\i686-pc-windows-msvc\release\red4-oracle.exe 200 1 [corpus files]
```

`RED4_ORACLE_EXPORT=1` makes the oracle call the exported `ClsMain` of whatever DLL
`RED4_ORACLE_DLL` points to, which is how the i686 build of `cls-red4` is checked.
`RED4_ORACLE_PARTIAL=1` makes the host deliver reads in odd-sized pieces.

Results at the time of writing:

* LZX encoder: 6,600+ inputs (1 B to 1.6 MiB; random, text, LZ-structured and slices of real
  binaries) all byte-identical, including the 512 KiB window-slide path. The decoder
  reproduces the input for every original output.
* Containers: 600+ synthetic streams (gaps, stored chunks, 64 KiB chunks with `comp < 0x20`
  wrap, decoys, size < `ms`, headers in the last KiB). Packed output is identical, and the
  original and the port unpack each other's streams.
* Real FreeArc 0.67 (`Arc.exe`, the commands from `pack.bat` / `unpack.bat`): archives made
  with the original and the port are byte-identical, and all four create/extract
  combinations restore the files exactly.

No real game data containing RDLX containers was available, so all container tests use
synthetic containers built to the format above.
