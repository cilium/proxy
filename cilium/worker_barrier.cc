#include "cilium/worker_barrier.h"

#include <functional>
#include <memory>

#include "envoy/common/optref.h"
#include "envoy/event/dispatcher.h"
#include "envoy/server/factory_context.h"
#include "envoy/singleton/instance.h"
#include "envoy/singleton/manager.h"
#include "envoy/thread_local/thread_local.h"
#include "envoy/thread_local/thread_local_object.h"

namespace Envoy {
namespace Cilium {
namespace {

SINGLETON_MANAGER_REGISTRATION(cilium_worker_barrier);

class WorkerBarrier : public Singleton::Instance {
public:
  explicit WorkerBarrier(ThreadLocal::SlotAllocator& allocator) : slot_(allocator) {
    // The slot must be initialized on each thread before runOnAllThreads can read it.
    slot_.set([](Event::Dispatcher&) { return ThreadLocal::ThreadLocalObjectSharedPtr{}; });
  }

  void runAfterWorkers(const std::function<void()>& callback) {
    slot_.runOnAllThreads([](OptRef<ThreadLocal::ThreadLocalObject>) {}, callback);
  }

private:
  ThreadLocal::TypedSlot<> slot_;
};

} // namespace

void runAfterWorkers(Server::Configuration::ServerFactoryContext& context,
                     const std::function<void()>& callback) {
  // Pin the slot to the server so listener and policy teardown cannot retire it.
  auto barrier = context.singletonManager().getTyped<WorkerBarrier>(
      SINGLETON_MANAGER_REGISTERED_NAME(cilium_worker_barrier),
      [&context] { return std::make_shared<WorkerBarrier>(context.threadLocal()); }, /*pin=*/true);
  barrier->runAfterWorkers(callback);
}

} // namespace Cilium
} // namespace Envoy
