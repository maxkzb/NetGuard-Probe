CXX ?= g++
CXXFLAGS ?= -std=c++17 -O3 -Wall -Wextra -Wpedantic -pthread
NO_PCAP ?= 0
ifeq ($(NO_PCAP),1)
PCAP_AVAILABLE := no
else
PCAP_AVAILABLE := $(shell printf '\043include <pcap.h>\nint main(){return pcap_lib_version()==nullptr;}\n' | $(CXX) -x c++ - -lpcap -o /dev/null >/dev/null 2>&1 && echo yes)
endif
ifeq ($(PCAP_AVAILABLE),yes)
LDLIBS += -lpcap
else
CPPFLAGS += -DNETGUARD_NO_PCAP
endif
CPPFLAGS += -Iinclude

.PHONY: all clean test
all: netguard-probe
netguard-probe: src/main.cpp $(wildcard include/*.hpp)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) src/main.cpp -o $@ $(LDLIBS)
test: netguard-probe
	$(CXX) -Iinclude $(CXXFLAGS) ../tests/test_decoder.cpp -o test-decoder
	./test-decoder
clean:
	rm -f netguard-probe test-decoder
