PREFIX ?= /usr/local
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS += -pthread

all: walletscan

walletscan: walletscan.c wordlists.h
	$(CC) $(CFLAGS) -o $@ walletscan.c $(LDFLAGS)

# Compile the seed word lists into the binary.
wordlists.h: wordlists/bip39-english.txt wordlists/electrum-old.txt
	{ \
		echo 'static const char wordlist_bip39_english[] ='; \
		sed 's/.*/    "&\\n"/' wordlists/bip39-english.txt; \
		echo ';'; \
		echo 'static const char wordlist_electrum_old[] ='; \
		sed 's/.*/    "&\\n"/' wordlists/electrum-old.txt; \
		echo ';'; \
	} > $@

test: walletscan
	./test/run.sh

install: walletscan
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/share/walletscan/wordlists $(DESTDIR)$(PREFIX)/share/walletscan/patterns
	install -m 755 walletscan walletscan-analyze $(DESTDIR)$(PREFIX)/bin/
	install -m 644 wordlists/*.txt $(DESTDIR)$(PREFIX)/share/walletscan/wordlists/
	install -m 644 patterns/*.txt $(DESTDIR)$(PREFIX)/share/walletscan/patterns/

clean:
	rm -f walletscan wordlists.h

.PHONY: all test install clean
