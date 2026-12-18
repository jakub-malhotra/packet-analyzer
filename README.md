# packet-analyzer

A C++23 network packet parser built with `libpcap` (work in progress).


## Build (Debug + ASan/UBSan)
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

## Capture & Run
Replace `enp0s3` with network interface
```bash
mkdir -p data
sudo tcpdump -i enp0s3 -c 500 -w data/sample.pcap
./build/packet-analyzer data/sample.pcap
```

## Run Unit Tests (GoogleTest + Sanitizers)
```bash
ctest --test-dir build --output-on-failure
```

## Compare Against `tshark`
```bash
cp data/sample.pcap /tmp/sample.pcap
diff -u \
  <(tshark -r /tmp/sample.pcap -T fields -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport) \
  <(./build/packet-analyzer data/sample.pcap)
```

## Fuzz Testing (`libFuzzer` + ASan/UBSan)
```bash
clang++ -std=c++23 -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
  fuzz_parser.cpp parser.cpp -o build/fuzz_parser
./build/fuzz_parser -max_total_time=300
```