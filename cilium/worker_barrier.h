#pragma once

#include <functional>

namespace Envoy {

namespace Server {
namespace Configuration {
class ServerFactoryContext;
} // namespace Configuration
} // namespace Server

namespace Cilium {

// Call on the main thread. The callback is posted back to the main dispatcher after every
// registered worker has reached a callback in its dispatcher queue.
void runAfterWorkers(Server::Configuration::ServerFactoryContext& context,
                     const std::function<void()>& callback);

} // namespace Cilium
} // namespace Envoy
