CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -pedantic
WIN98_CC ?= wcl386

.PHONY: all win98 clean

all: vsa100_dvi_shiftfix

vsa100_dvi_shiftfix: vsa100_dvi_shiftfix.c
	$(CC) $(CFLAGS) -o $@ $<

# Requires an initialized Open Watcom environment.
win98: vsa100_dvi_shiftfix.c
	$(WIN98_CC) -q -bt=nt -w4 -we -oneatx vsa100_dvi_shiftfix.c
	$(RM) vsa100_dvi_shiftfix.obj

clean:
	$(RM) vsa100_dvi_shiftfix vsa100_dvi_shiftfix.exe vsa100_dvi_shiftfix.obj
