## cmake
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --verbose
```

## capture sample
Use proper network interface name (`eth0`, `enp0s3`):
```bash
sudo tcpdump -i [interface] -c 500 -w data/sample.pcap
```

## run sample
```bash
./build/packet-analyzer data/sample.pcap
```