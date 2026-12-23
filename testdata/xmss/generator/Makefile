# Builds the deterministic oracle generator against a pinned checkout of
# XMSS/xmss-reference (the non-fast core, matching the existing corpus).
#
#   make XMSS_REFERENCE=/path/to/xmss-reference
#
# The reference is not vendored here; see README.md for the pin.

XMSS_REFERENCE ?= ../xmss-reference
CC ?= cc
CFLAGS ?= -O3 -Wall -Wextra -Wpedantic

REF_SOURCES = \
	$(XMSS_REFERENCE)/params.c \
	$(XMSS_REFERENCE)/hash.c \
	$(XMSS_REFERENCE)/fips202.c \
	$(XMSS_REFERENCE)/hash_address.c \
	$(XMSS_REFERENCE)/wots.c \
	$(XMSS_REFERENCE)/xmss.c \
	$(XMSS_REFERENCE)/xmss_core.c \
	$(XMSS_REFERENCE)/xmss_commons.c \
	$(XMSS_REFERENCE)/utils.c

oracle: oracle.c $(REF_SOURCES)
	$(CC) $(CFLAGS) -I$(XMSS_REFERENCE) -o $@ $(REF_SOURCES) oracle.c -lcrypto

clean:
	rm -f oracle

.PHONY: clean
