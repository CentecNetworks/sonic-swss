INCLUDES = -I $(top_srcdir) -I $(top_srcdir)/warmrestart

bin_PROGRAMS = arp2hostd

if DEBUG
DBGFLAGS = -ggdb -DDEBUG
else
DBGFLAGS = -g
endif

arp2hostd_SOURCES = arp2hostd.cpp arp2host.cpp

arp2hostd_CFLAGS = $(DBGFLAGS) $(AM_CFLAGS) $(CFLAGS_COMMON) $(CFLAGS_ASAN)
arp2hostd_CPPFLAGS = $(DBGFLAGS) $(AM_CFLAGS) $(CFLAGS_COMMON) $(CFLAGS_ASAN)
arp2hostd_LDADD = $(LDFLAGS_ASAN) -lswsscommon

if GCOV_ENABLED
arp2hostd_SOURCES += ../gcovpreload/gcovpreload.cpp
endif

if ASAN_ENABLED
arp2hostd_SOURCES += $(top_srcdir)/lib/asan.cpp $(top_srcdir)/lib/asan_ctor.cpp
endif
