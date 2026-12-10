@echo off
if "%WATCOM%"=="" goto no_watcom

set PATH=%WATCOM%\BINNT;%WATCOM%\BINW;%PATH%
set INCLUDE=%WATCOM%\H;%WATCOM%\H\NT

wcl386 -q -bt=nt -w4 -we -oneatx vsa100_dvi_shiftfix.c
if errorlevel 1 goto build_failed

if exist vsa100_dvi_shiftfix.obj del vsa100_dvi_shiftfix.obj
echo Built vsa100_dvi_shiftfix.exe for Windows 98 and later.
goto end

:no_watcom
echo ERROR: WATCOM is not set to the Open Watcom installation directory.
echo Example: set WATCOM=C:\WATCOM
goto end

:build_failed
echo ERROR: Build failed.

:end
