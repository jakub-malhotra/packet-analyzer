# packet-analyzer

A C++23 network packet parser and stateful flow tracker built with `libpcap` (work in progress).

## Build (Debug + ASan/UBSan)
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

## Capture & Run Top Flows
Replace `enp0s3` with your network interface:
```bash
mkdir -p data
sudo tcpdump -i enp0s3 -c 500 -w data/sample.pcap
./build/packet-analyzer -r data/sample.pcap --top 10
```

## Run Unit Tests (GoogleTest + Sanitizers)
```bash
ctest --test-dir build --output-on-failure
```

## Compare Flow Table Against `tshark`
```bash
cp data/sample.pcap /tmp/sample.pcap
tshark -r /tmp/sample.pcap -q -z conv,tcp
./build/packet-analyzer -r data/sample.pcap --top 10
```

### Differences vs. `tshark -q -z conv,tcp`
- **Sort order:** Sorted by total bytes instead of total packets.
- **Protocols:** Shows TCP and UDP together (`tshark` splits `conv,tcp` and `conv,udp`).
- **Endpoint order:** Smaller IP is always `Endpoint A`; `tshark` puts the first sender on the left.
- **Byte counts:** Prints exact bytes (`563254`) instead of rounded `kB` (`563 kB`).
- **Memory limits:** Expires idle flows (`60s` TCP, `30s` UDP) and caps the table at 1M flows; `tshark` keeps the whole file in RAM.

## Fuzz Testing (`libFuzzer` + ASan/UBSan)
```bash
clang++ -std=c++23 -g -O1 -I include -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
  tests/fuzz_parser.cpp src/parser.cpp -o build/fuzz_parser
./build/fuzz_parser -max_total_time=300
```