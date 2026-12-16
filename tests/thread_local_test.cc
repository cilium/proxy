#include <array>
#include <cstddef>
#include <optional>

#include "envoy/api/api.h"
#include "envoy/config/route/v3/route.pb.h"
#include "envoy/event/dispatcher.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"

#include "source/common/common/thread.h"
#include "source/common/init/manager_impl.h"
#include "source/common/router/route_provider_manager.h"
#include "source/common/thread_local/thread_local_impl.h"

#include "test/mocks/server/server_factory_context.h"
#include "test/test_common/thread_factory_for_test.h"
#include "test/test_common/utility.h"

#include "cilium/worker_barrier.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

namespace Envoy {
namespace Cilium {
namespace {

class ThreadLocalLifecycleTest : public testing::Test {
protected:
  ThreadLocalLifecycleTest() {
    tls_.registerThread(*dispatcher_, true);
    ON_CALL(context_, threadLocal()).WillByDefault(testing::ReturnRef(tls_));
  }

  ~ThreadLocalLifecycleTest() override {
    tls_.shutdownGlobalThreading();
    tls_.shutdownThread();
  }

  Api::ApiPtr api_{Api::createApiForTest()};
  Event::DispatcherPtr dispatcher_{api_->allocateDispatcher("main")};
  ThreadLocal::InstanceImpl tls_;
  testing::NiceMock<Server::Configuration::MockServerFactoryContext> context_;
};

TEST_F(ThreadLocalLifecycleTest, RdsUpdateAfterReplacingWarmingListener) {
  auto worker = api_->allocateDispatcher("worker");
  tls_.registerThread(*worker, false);

  Router::RouteConfigProviderManagerImpl manager(std::nullopt);
  Init::ManagerImpl old_listener_init("old_listener");
  Init::ManagerImpl new_listener_init("new_listener");
  envoy::extensions::filters::network::http_connection_manager::v3::Rds rds;
  rds.mutable_config_source()->set_path("rds.yaml");
  rds.set_route_config_name("old");

  auto provider = manager.createRdsRouteConfigProvider(rds, context_, "test.", old_listener_init);

  // Replacing a warming listener drops its RDS provider and creates a new one in the same
  // main-dispatcher turn. The replacement can reuse the retired provider's thread-local slot.
  provider.reset();
  rds.set_route_config_name("new");
  provider = manager.createRdsRouteConfigProvider(rds, context_, "test.", new_listener_init);

  // Run work deferred by slot retirement before delivering the replacement's first RDS update.
  Thread::threadFactoryForTest()
      .createThread([&worker] { worker->run(Event::Dispatcher::RunType::NonBlock); })
      ->join();
  dispatcher_->run(Event::Dispatcher::RunType::NonBlock);

  envoy::config::route::v3::RouteConfiguration route;
  route.set_name("new");
  const auto resources = TestUtility::decodeResources({route});
  auto* callbacks = context_.cluster_manager_.subscription_factory_.callbacks_;
  const auto status = callbacks->onConfigUpdate(resources.refvec_, "1");
  ASSERT_TRUE(status.ok()) << status;
  EXPECT_NE(provider->configCast(), nullptr);
  ASSERT_TRUE(provider->configInfo().has_value());
  EXPECT_EQ(provider->configInfo()->version_, "1");
}

TEST_F(ThreadLocalLifecycleTest, RunAfterWorkersWaitsForEveryDispatcher) {
  std::array<Event::DispatcherPtr, 2> workers{api_->allocateDispatcher("worker_0"),
                                              api_->allocateDispatcher("worker_1")};
  std::array<bool, 2> prior_work_done{};
  unsigned int calls = 0;
  for (std::size_t i = 0; i < workers.size(); ++i) {
    tls_.registerThread(*workers[i], false);
    workers[i]->post([&, i] { prior_work_done[i] = true; });
  }

  runAfterWorkers(context_, [&] {
    EXPECT_TRUE(Thread::MainThread::isMainThread());
    EXPECT_TRUE(prior_work_done[0]);
    EXPECT_TRUE(prior_work_done[1]);
    ++calls;
  });

  // Drain main even while the worker queues are stopped, so an early post cannot pass.
  dispatcher_->run(Event::Dispatcher::RunType::NonBlock);
  EXPECT_EQ(calls, 0);

  for (std::size_t i = 0; i < workers.size(); ++i) {
    auto worker = Thread::threadFactoryForTest().createThread(
        [&, i] { workers[i]->run(Event::Dispatcher::RunType::NonBlock); });
    worker->join();
    dispatcher_->run(Event::Dispatcher::RunType::NonBlock);
    EXPECT_EQ(calls, i == workers.size() - 1 ? 1 : 0);
  }
}

} // namespace
} // namespace Cilium
} // namespace Envoy
