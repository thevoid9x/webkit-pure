# PS5 WebKit + C-GCIB chain (pure-syscall kernel stage)
Supported firmware: 7.00 through 13.60 userland; GCIB kernel profiles: 13.60, 14.00, 14.40 (14.00/14.40 statically verified with the same ioctl ABI). Full 14.00 chain requires `offsets/14.00.js` from a 14.00 WebKit ELF. (Dev Test version)

## Kernel stage (src/gcib.js, default)
Pure-syscall C-GCIB lane — no libSceGnmDriver needed:
1. Open /dev/dmem0 + /dev/gc from the WebKit process (stage0 doubles as the
   sandbox-reachability probe; errnos are logged).
2. dmem alloc (cmd/target/ioring), map via sceKernelMapDirectMemory (raw mmap fallback).
3. PM4 NOPs + WRITE_DATA magic dwords to target (PA or VA via wrRawPa); arm IB via
   /dev/gc ioctl 0xC0848119 subcmd 0x10001 (auth bypass, 13.60 live-confirmed).
4. GPU fetch is compositor-driven (no doorbell from pure syscalls) — target
   polled up to GCIB_CFG.pollMs.
5. On hit: DMA_DATA physical read verified, `window.krw` = {read, write, scan}
   exposed in the browser console. Full log on the page.

Set `window.KERNEL_STAGE = "pure"` before load to stop after userland ARW.

## Tunables
window.GCIB_CFG = { wrRawPa (default true: WRITE_DATA dst PA; false: VA),
  dmaDstVa (default true: DMA_DATA dst mapped VA; false: PA), dmaDirRead (0x50000000/0x90000000),
  dmaBytesDwords, pollMs, writeSettleMs, scanPollMs, scanLo, scanHi, scanStep, ibFlags, resetAfterOp }

## Usage
python serve.py, open on PS5 browser. All progress logged on the page.
`nc`-style interaction is not used here — drive via `window.krw` in the
browser console or extend gcib.js stage 4 (cred patch offsets in
D:\Playstation Research\PS5\SESSION_STATE.md pass 8).

## Credits
Dr. Yenyen

## Disclaimer
Coming Soon