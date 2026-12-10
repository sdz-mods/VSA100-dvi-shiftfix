# VSA-100 NT digital-image shift fix

`vsa100_dvi_shiftfix` patches Voodoo4/Voodoo5 NT-family miniport drivers that
shift the digital image four pixels to the right.

The original NT driver clears the entire VSA-100 `miscInit0` register while
initializing the overlay surface. This erases the digital-output blanking delay
programmed by the video BIOS. DOS and Windows 9x preserve that setting, which
is why the problem appears only under NT-family operating systems and only on
the digital output.

The patch removes only the compiled form of:

```c
RegisterMap->miscInit0 = 0;
```

The adjacent `lfbMemoryConfig` and video-processor initialization are left
unchanged.

## Use

Check a driver without modifying it:

```text
vsa100_dvi_shiftfix.exe --check 3dfxvsm.sys
```

Patch it in place. The original is saved as `3dfxvsm.sys.bak`:

```text
vsa100_dvi_shiftfix.exe 3dfxvsm.sys
```

Write a separate patched file:

```text
vsa100_dvi_shiftfix.exe 3dfxvsm.sys 3dfxvsm-fixed.sys
```

Existing backup and output files are never overwritten. PE checksums are
recalculated after patching. `--force` bypasses only the 3dfx text-marker
check; the utility still requires one unique, structurally validated code
signature in an executable PE section.

Patch the miniport in the extracted installation package before installing
the driver. Windows may otherwise restore its original copy from the driver
cache.

## Supported code families

- Official 3dfx Windows NT 4 miniports (`3DFXVSNM.SYS`)
- Official 3dfx Windows 2000 miniports (`3DFXVSM.SYS`)
- 32-bit Windows 2000/XP community miniports derived from the 3dfx source
- SFFT 64-bit miniports that retain the affected initialization code

The utility uses instruction and surrounding-register signatures rather than
fixed file offsets. It recognizes both original and already-patched drivers.

## Build

With GCC or MinGW:

```text
make
```

For a Windows 98-compatible executable, initialize Open Watcom and run:

```text
set WATCOM=C:\WATCOM
BUILD_WIN98.BAT
```
