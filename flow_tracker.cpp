#include "flow_tracker.hpp"

// Sorts the two endpoints so packets going A->B and B->A share the same flow key.
DirectionalFlowKey make_flow_key(const Endpoint& source, const Endpoint& destination, std::uint8_t protocol) {
    if (source <= destination) {
        return {{source, destination, protocol}, true};
    }
    return {{destination, source, protocol}, false};
}
