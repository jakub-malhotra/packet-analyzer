# packet-analyzer

A C++23 packet parser, live network capture engine, and lock-free sharded flow tracker built with `libpcap`.

## Build

Debug with AddressSanitizer + UBSan:
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

Separate ThreadSanitizer build (for race detection):
```bash
cmake -S . -B build-tsan -DCMAKE_BUILD_TYPE=Debug -DENABLE_TSAN=ON
cmake --build build-tsan
```

## Offline & Live Capture

Offline `.pcap` file:
```bash
./build/packet-analyzer -r data/sample.pcap --top 10 --workers 4
```

Live interface capture without root (`Ctrl+C` prints the final flow table):
```bash
sudo setcap cap_net_raw,cap_net_admin=eip ./build/packet-analyzer
./build/packet-analyzer -i enp0s3 --top 10 --workers 4
```

## Run Unit Tests
```bash
ctest --test-dir build --output-on-failure
ctest --test-dir build-tsan --output-on-failure
```

## Private Namespace Lab & `iperf3` Load Test
```bash
sudo ip netns add attacker
sudo ip netns add victim
sudo ip link add veth-a type veth peer name veth-v
sudo ip link set veth-a netns attacker
sudo ip link set veth-v netns victim
sudo ip netns exec attacker ip addr add 10.0.0.1/24 dev veth-a
sudo ip netns exec victim ip addr add 10.0.0.2/24 dev veth-v
sudo ip netns exec attacker ip link set veth-a up
sudo ip netns exec victim ip link set veth-v up

# Run in 3 terminals:
sudo ip netns exec victim iperf3 -s
sudo ip netns exec victim ./build/packet-analyzer -i veth-v --workers 4 --top 10
sudo ip netns exec attacker iperf3 -c 10.0.0.2 -t 10
```

## Compare Flow Table Against `tshark`
```bash
cp data/sample.pcap /tmp/sample.pcap
tshark -r /tmp/sample.pcap -q -z conv,tcp
./build/packet-analyzer -r data/sample.pcap --top 10
```

### Differences vs. `tshark -q -z conv,tcp`
- **Sort order:** Sorted by total bytes instead of total packets.
- **Protocols:** Shows TCP, UDP, and ICMP together (`tshark` splits `conv,tcp` and `conv,udp`).
- **Endpoint order:** Smaller IP is always `