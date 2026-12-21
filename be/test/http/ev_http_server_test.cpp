// Copyright 2021-present StarRocks, Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "http/ev_http_server.h"

#include <fcntl.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include "http/http_channel.h"
#include "http/http_client.h"
#include "http/http_handler.h"
#include "http/http_method.h"
#include "http/http_request.h"
#include "testutil/assert.h"
#include "testutil/sync_point.h"
#include "util/defer_op.h"

namespace starrocks {

// Echoes the worker thread id into the response body so the caller can
// verify that requests genuinely fan out across the worker pool — the
// SO_REUSEPORT load-balancing hash should distribute connections across
// listening fds, and each fd's owner is a distinct libevent worker
// thread.
class WorkerEchoHandler : public HttpHandler {
public:
    void handle(HttpRequest* req) override {
        std::string body =
                "worker_thread_id=" + std::to_string(std::hash<std::thread::id>{}(std::this_thread::get_id()));
        HttpChannel::send_reply(req, body);
        ++served_count;
    }

    std::atomic<int> served_count{0};
};

// All cases in this fixture exercise the multi-worker SO_REUSEPORT
// startup / serve / shutdown path that PR #72956 introduced. With
// num_workers >= 2, workers 1..N-1 each call `listen_with_reuseport`
// and serve traffic on their own listening fd; worker 0 keeps the
// shared `_server_fd`.
class EvHttpServerTest : public ::testing::Test {
protected:
    void SetUp() override { _handler = std::make_unique<WorkerEchoHandler>(); }

    std::unique_ptr<EvHttpServer> make_server(int num_workers) {
        auto server = std::make_unique<EvHttpServer>(0 /* port — kernel-assigned */, num_workers);
        EXPECT_TRUE(server->register_handler(GET, "/echo", _handler.get()));
        return server;
    }

    std::unique_ptr<WorkerEchoHandler> _handler;
};

// Multi-worker startup + serve + clean shutdown.
//
// Exercises:
//  - per-worker `listen_with_reuseport` socket creation (workers 1..N-1)
//  - successful `bind()` / `listen()` on the per-worker fd
//  - `evhttp_accept_socket` on the per-worker fd
//  - request handling on per-worker libevent loop
//  - `stop()`'s locked snapshot of `_worker_fds`
//  - `join()`'s close of every worker fd
TEST_F(EvHttpServerTest, multi_worker_serve_and_shutdown) {
    auto server = make_server(4);
    ASSERT_OK(server->start());
    int port = server->get_real_port();
    ASSERT_GT(port, 0);

    std::string base = "http://127.0.0.1:" + std::to_string(port);

    // Send a batch of requests — at least one per worker. The kernel
    // SO_REUSEPORT hash distributes connections across listeners, so a
    // few of these should land on workers 1..3 (the ones that own a
    // SO_REUSEPORT fd) rather than worker 0 (shared fd).
    constexpr int N_REQUESTS = 16;
    for (int i = 0; i < N_REQUESTS; ++i) {
        HttpClient client;
        ASSERT_OK(client.init(base + "/echo"));
        client.set_method(GET);
        std::string resp;
        ASSERT_OK(client.execute(&resp));
        ASSERT_NE(std::string::npos, resp.find("worker_thread_id="));
    }
    ASSERT_EQ(N_REQUESTS, _handler->served_count.load());

    // Clean shutdown — must not hang. The PR #72956 review surfaced a
    // race where stop() walked _worker_fds without taking _rw_lock; the
    // fix snapshots under the lock. This call exercises the locked path.
    server->stop();
    server->join();
}

// Single-worker server: should bypass SO_REUSEPORT entirely (every
// connection lands on `_server_fd`). Verifies the legacy / fallback
// path still works after the SO_REUSEPORT changes.
TEST_F(EvHttpServerTest, single_worker_uses_shared_fd) {
    auto server = make_server(1);
    ASSERT_OK(server->start());
    int port = server->get_real_port();
    ASSERT_GT(port, 0);

    std::string base = "http://127.0.0.1:" + std::to_string(port);
    HttpClient client;
    ASSERT_OK(client.init(base + "/echo"));
    client.set_method(GET);
    std::string resp;
    ASSERT_OK(client.execute(&resp));
    ASSERT_NE(std::string::npos, resp.find("worker_thread_id="));

    server->stop();
    server->join();
}

// Validates that two SO_REUSEPORT-enabled EvHttpServers asking for `port=0`
// each get a kernel-assigned port that does not collide with the other —
// the auto-assignment path must not accidentally fold s2 into s1's
// reuseport group at the same port.
TEST_F(EvHttpServerTest, port_auto_assignment_distinct) {
    auto s1 = make_server(2);
    auto s2 = make_server(2);
    ASSERT_OK(s1->start());
    ASSERT_OK(s2->start());
    EXPECT_NE(s1->get_real_port(), s2->get_real_port());
    EXPECT_GT(s1->get_real_port(), 0);
    EXPECT_GT(s2->get_real_port(), 0);

    // Round-trip a request against each server before tearing down. Without
    // it stop() can race with worker startup: event_base_loopbreak() called
    // before the worker's event_base_loop() starts iterating is dropped,
    // because libevent resets event_break to 0 on every loop entry. Once
    // the listener is then shutdown(), accept() returns EINVAL on every
    // wake and the loop spins (caught by the gtest 5-minute timeout). The
    // request guarantees the worker has entered dispatch before we stop.
    auto warm = [](EvHttpServer* server) {
        HttpClient client;
        std::string url = "http://127.0.0.1:" + std::to_string(server->get_real_port()) + "/echo";
        ASSERT_OK(client.init(url));
        client.set_method(GET);
        std::string resp;
        ASSERT_OK(client.execute(&resp));
    };
    warm(s1.get());
    warm(s2.get());

    s1->stop();
    s2->stop();
    s1->join();
    s2->join();
}

// Stress: rapid-fire concurrent connections against an 8-worker server
// — verifies the SO_REUSEPORT load-balancing path stays correct under
// concurrent accept(), and that none of the workers' listening fds
// leak or hang.
TEST_F(EvHttpServerTest, concurrent_connections_multi_worker) {
    auto server = make_server(8);
    ASSERT_OK(server->start());
    int port = server->get_real_port();
    std::string base = "http://127.0.0.1:" + std::to_string(port);

    constexpr int N_THREADS = 8;
    constexpr int REQS_PER_THREAD = 8;
    std::vector<std::thread> clients;
    std::atomic<int> ok_count{0};
    for (int t = 0; t < N_THREADS; ++t) {
        clients.emplace_back([&]() {
            for (int i = 0; i < REQS_PER_THREAD; ++i) {
                HttpClient c;
                if (!c.init(base + "/echo").ok()) continue;
                c.set_method(GET);
                std::string r;
                if (c.execute(&r).ok()) ++ok_count;
            }
        });
    }
    for (auto& th : clients) th.join();
    EXPECT_EQ(N_THREADS * REQS_PER_THREAD, ok_count.load());
    EXPECT_EQ(N_THREADS * REQS_PER_THREAD, _handler->served_count.load());

    server->stop();
    server->join();
}

// evhttp_accept_socket() hands the listening fd to libevent (LEV_OPT_CLOSE_ON_FREE),
// so evhttp_free() closes it. join() must not leave any fd that libevent will close
// again: once join() has closed _server_fd, its number is the lowest free fd and the
// next socket()/open() in the process (e.g. a brpc health check) reuses it. The sync
// point grabs the freed fd numbers right before evhttp_free() and checks they survive.
static void verify_join_does_not_close_foreign_fds(int num_workers) {
    auto handler = std::make_unique<WorkerEchoHandler>();
    auto server = std::make_unique<EvHttpServer>(0, num_workers);
    ASSERT_TRUE(server->register_handler(GET, "/echo", handler.get()));
    ASSERT_OK(server->start());

    // Make sure the workers have entered dispatch before stop(), see port_auto_assignment_distinct.
    {
        HttpClient client;
        ASSERT_OK(client.init("http://127.0.0.1:" + std::to_string(server->get_real_port()) + "/echo"));
        client.set_method(GET);
        std::string resp;
        ASSERT_OK(client.execute(&resp));
    }

    std::vector<int> foreign_fds;
    SyncPoint::GetInstance()->SetCallBack("EvHttpServer::join:before_evhttp_free", [&](void*) {
        for (int i = 0; i < num_workers + 1; ++i) {
            int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            if (fd >= 0) foreign_fds.push_back(fd);
        }
    });
    SyncPoint::GetInstance()->EnableProcessing();
    DeferOp defer([]() {
        SyncPoint::GetInstance()->DisableProcessing();
        SyncPoint::GetInstance()->ClearCallBack("EvHttpServer::join:before_evhttp_free");
    });

    server->stop();
    server->join();

    ASSERT_EQ(num_workers + 1, foreign_fds.size());
    for (int fd : foreign_fds) {
        EXPECT_NE(-1, ::fcntl(fd, F_GETFD)) << "fd " << fd << " was closed by EvHttpServer::join()";
        ::close(fd);
    }
}

TEST_F(EvHttpServerTest, join_does_not_close_foreign_fds_single_worker) {
    verify_join_does_not_close_foreign_fds(1);
}

TEST_F(EvHttpServerTest, join_does_not_close_foreign_fds_multi_worker) {
    verify_join_does_not_close_foreign_fds(4);
}

// stop() right after start() must not leave any worker running, whatever stage of setup it had
// reached. The workers are not synchronised with stop() here, so this relies on timing.
static void verify_stop_right_after_start(int num_workers) {
    // not deleted if join() hangs, the detached thread still uses it
    auto* server = new EvHttpServer(0, num_workers);
    ASSERT_OK(server->start());
    server->stop();
    auto joined = std::make_shared<std::promise<void>>();
    auto fut = joined->get_future();
    std::thread([server, joined] {
        server->join();
        joined->set_value();
    }).detach();
    ASSERT_EQ(std::future_status::ready, fut.wait_for(std::chrono::seconds(5)));
    delete server;
}

TEST_F(EvHttpServerTest, stop_right_after_start) {
    verify_stop_right_after_start(8);
}

TEST_F(EvHttpServerTest, stop_right_after_start_repeated) {
    for (int i = 0; i < 50; ++i) {
        verify_stop_right_after_start(4);
        if (::testing::Test::HasFatalFailure()) return;
    }
}

// Holds worker `held_worker` at the sync point `held_point` while stop() runs, then releases it and
// requires join() to return. The held worker is either before publishing its listener
// ("EvHttpServer::worker:before_publish") or published but not yet in the event loop
// ("EvHttpServer::worker:before_dispatch"). Worker 0 listens on a dup of _server_fd, workers
// 1..N-1 on their own SO_REUSEPORT fd; `expect_own_listener` is what the held worker must have
// selected, so a reuseport test cannot pass on the dup fallback. Also checks that no fd handed to
// libevent is closed twice, see verify_join_does_not_close_foreign_fds.
static void verify_stop_with_held_worker(const char* held_point, int num_workers, int held_worker,
                                         bool expect_own_listener) {
    // Shared with the sync point callbacks, which can outlive the test if join() hangs.
    struct State {
        std::mutex mutex;
        std::condition_variable cv;
        bool reached = false;
        bool released = false;
        std::vector<int> foreign_fds;
        std::map<int, bool> own_listener; // worker -> has its own SO_REUSEPORT listener

        void release() {
            std::lock_guard<std::mutex> l(mutex);
            released = true;
            cv.notify_all();
        }
    };
    auto state = std::make_shared<State>();

    SyncPoint::GetInstance()->SetCallBack("EvHttpServer::worker:listener_selected", [state](void* arg) {
        const auto* choice = static_cast<std::pair<int, bool>*>(arg);
        std::lock_guard<std::mutex> l(state->mutex);
        state->own_listener[choice->first] = choice->second;
    });
    SyncPoint::GetInstance()->SetCallBack(held_point, [state, held_worker](void* arg) {
        if (*static_cast<int*>(arg) != held_worker) return;
        std::unique_lock<std::mutex> l(state->mutex);
        state->reached = true;
        state->cv.notify_all();
        state->cv.wait(l, [&] { return state->released; });
    });
    SyncPoint::GetInstance()->SetCallBack("EvHttpServer::join:before_evhttp_free", [state, num_workers](void*) {
        std::lock_guard<std::mutex> l(state->mutex);
        for (int i = 0; i < num_workers + 1; ++i) {
            int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            if (fd >= 0) state->foreign_fds.push_back(fd);
        }
    });
    SyncPoint::GetInstance()->EnableProcessing();
    DeferOp defer([&]() {
        state->release();
        SyncPoint::GetInstance()->DisableProcessing();
        SyncPoint::GetInstance()->ClearCallBack(held_point);
        SyncPoint::GetInstance()->ClearCallBack("EvHttpServer::worker:listener_selected");
        SyncPoint::GetInstance()->ClearCallBack("EvHttpServer::join:before_evhttp_free");
    });

    // not deleted if join() hangs, the detached thread still uses it
    auto* server = new EvHttpServer(0, num_workers);
    ASSERT_OK(server->start());
    {
        std::unique_lock<std::mutex> l(state->mutex);
        ASSERT_TRUE(state->cv.wait_for(l, std::chrono::seconds(5), [&] { return state->reached; }));
        // The listener is selected before any held point, so the entry exists by now.
        ASSERT_EQ(1, state->own_listener.count(held_worker));
        EXPECT_EQ(expect_own_listener, state->own_listener[held_worker]);
    }

    server->stop();
    state->release();

    auto joined = std::make_shared<std::promise<void>>();
    auto fut = joined->get_future();
    std::thread([server, joined] {
        server->join();
        joined->set_value();
    }).detach();
    ASSERT_EQ(std::future_status::ready, fut.wait_for(std::chrono::seconds(5)));
    delete server;

    std::lock_guard<std::mutex> l(state->mutex);
    ASSERT_EQ(num_workers + 1, state->foreign_fds.size());
    for (int fd : state->foreign_fds) {
        EXPECT_NE(-1, ::fcntl(fd, F_GETFD)) << "fd " << fd << " was closed by EvHttpServer::join()";
        ::close(fd);
    }
}

TEST_F(EvHttpServerTest, stop_before_publish_dup_fd_worker) {
    verify_stop_with_held_worker("EvHttpServer::worker:before_publish", 4, 0, false);
}

TEST_F(EvHttpServerTest, stop_before_publish_reuseport_worker) {
    verify_stop_with_held_worker("EvHttpServer::worker:before_publish", 4, 3, true);
}

TEST_F(EvHttpServerTest, stop_before_publish_single_worker) {
    verify_stop_with_held_worker("EvHttpServer::worker:before_publish", 1, 0, false);
}

TEST_F(EvHttpServerTest, stop_before_dispatch_dup_fd_worker) {
    verify_stop_with_held_worker("EvHttpServer::worker:before_dispatch", 4, 0, false);
}

TEST_F(EvHttpServerTest, stop_before_dispatch_reuseport_worker) {
    verify_stop_with_held_worker("EvHttpServer::worker:before_dispatch", 4, 3, true);
}

TEST_F(EvHttpServerTest, stop_before_dispatch_single_worker) {
    verify_stop_with_held_worker("EvHttpServer::worker:before_dispatch", 1, 0, false);
}

// A wake pipe that cannot be created fails start() after _bind() opened the listener. join() is
// not called then, so start() itself must release the listener: connecting to the port must be refused.
TEST_F(EvHttpServerTest, start_failure_releases_listener) {
    std::atomic<int> pipe_calls{0};
    SyncPoint::GetInstance()->SetCallBack("EvHttpServer::start:inject_wake_pipe_failure", [&](void* arg) {
        // the second worker's pipe fails, so the first one has to be rolled back as well
        if (pipe_calls.fetch_add(1) == 1) *static_cast<bool*>(arg) = true;
    });
    SyncPoint::GetInstance()->EnableProcessing();
    DeferOp defer([&]() {
        SyncPoint::GetInstance()->DisableProcessing();
        SyncPoint::GetInstance()->ClearCallBack("EvHttpServer::start:inject_wake_pipe_failure");
    });

    EvHttpServer server(0, 4);
    Status st = server.start();
    ASSERT_FALSE(st.ok());
    EXPECT_NE(std::string::npos, st.message().find("wake pipe")) << st.to_string();
    EXPECT_EQ(2, pipe_calls.load());
    const int port = server.get_real_port();
    ASSERT_GT(port, 0);

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(fd, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    const int err = errno;
    ::close(fd);
    EXPECT_EQ(-1, rc) << "the listener is still open on port " << port;
    EXPECT_EQ(ECONNREFUSED, err);
}

// --------- AuthVerifier wiring (added with the HTTP-auth framework) ---------
//
// The auth tests use a dedicated handler that records invocations and a
// configurable need_auth() so we can exercise the four interesting paths:
//   1) verifier returns nullopt          -> handler is invoked
//   2) verifier returns AuthVerifyFailure -> handler is NOT invoked, response
//      carries the verifier-supplied status/headers/body verbatim
//   3) handler->need_auth() == false      -> verifier is bypassed entirely
//   4) no verifier wired                  -> handler runs unconditionally
class AuthProbeHandler : public HttpHandler {
public:
    explicit AuthProbeHandler(bool need_auth) : _need_auth(need_auth) {}
    void handle(HttpRequest* req) override {
        ++invocations;
        HttpChannel::send_reply(req, "handler-ok");
    }
    bool need_auth() const override { return _need_auth; }

    std::atomic<int> invocations{0};

private:
    bool _need_auth;
};

TEST(EvHttpServerAuthTest, verifier_returns_nullopt_dispatches_handler) {
    auto handler = std::make_unique<AuthProbeHandler>(true);
    auto server = std::make_unique<EvHttpServer>(0, 1);
    server->register_handler(GET, "/probe", handler.get());

    std::atomic<int> verifier_calls{0};
    server->set_auth_verifier(
            [&](HttpRequest*, HttpHandler::RequiredPrivilege) -> std::optional<EvHttpServer::AuthVerifyFailure> {
                ++verifier_calls;
                return std::nullopt;
            });

    ASSERT_OK(server->start());
    int port = server->get_real_port();
    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/probe";

    HttpClient client;
    ASSERT_OK(client.init(url));
    client.set_method(GET);
    std::string resp;
    ASSERT_OK(client.execute(&resp));
    EXPECT_EQ("handler-ok", resp);
    EXPECT_EQ(1, verifier_calls.load());
    EXPECT_EQ(1, handler->invocations.load());

    server->stop();
    server->join();
}

TEST(EvHttpServerAuthTest, verifier_returns_failure_short_circuits_handler) {
    auto handler = std::make_unique<AuthProbeHandler>(true);
    auto server = std::make_unique<EvHttpServer>(0, 1);
    server->register_handler(GET, "/probe", handler.get());

    std::atomic<int> verifier_calls{0};
    server->set_auth_verifier(
            [&](HttpRequest*, HttpHandler::RequiredPrivilege) -> std::optional<EvHttpServer::AuthVerifyFailure> {
                ++verifier_calls;
                EvHttpServer::AuthVerifyFailure f;
                f.http_status = HttpStatus::UNAUTHORIZED;
                f.www_authenticate = "Basic realm=\"\"";
                f.body = "{\"status\":\"FAILED\",\"code\":\"1\",\"message\":\"denied\"}";
                return f;
            });

    ASSERT_OK(server->start());
    int port = server->get_real_port();
    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/probe";

    HttpClient client;
    ASSERT_OK(client.init(url));
    client.set_method(GET);
    std::string resp;
    // HttpClient::init() sets CURLOPT_FAILONERROR, so the verifier's 401 short-circuit makes
    // execute() fail and the body is not delivered. The points under test are that the verifier
    // ran and the handler was bypassed (not the JSON body shaping, which FAILONERROR hides).
    EXPECT_FALSE(client.execute(&resp).ok());
    EXPECT_EQ(1, verifier_calls.load());
    EXPECT_EQ(0, handler->invocations.load());

    server->stop();
    server->join();
}

TEST(EvHttpServerAuthTest, handler_need_auth_false_bypasses_verifier) {
    auto handler = std::make_unique<AuthProbeHandler>(false);
    auto server = std::make_unique<EvHttpServer>(0, 1);
    server->register_handler(GET, "/probe", handler.get());

    std::atomic<int> verifier_calls{0};
    server->set_auth_verifier(
            [&](HttpRequest*, HttpHandler::RequiredPrivilege) -> std::optional<EvHttpServer::AuthVerifyFailure> {
                ++verifier_calls;
                // Verifier would reject if it ran, so seeing the handler run
                // is a strong signal that the verifier was bypassed.
                EvHttpServer::AuthVerifyFailure f;
                f.http_status = HttpStatus::UNAUTHORIZED;
                f.body = "should not be sent";
                return f;
            });

    ASSERT_OK(server->start());
    int port = server->get_real_port();
    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/probe";

    HttpClient client;
    ASSERT_OK(client.init(url));
    client.set_method(GET);
    std::string resp;
    ASSERT_OK(client.execute(&resp));
    EXPECT_EQ("handler-ok", resp);
    EXPECT_EQ(0, verifier_calls.load());
    EXPECT_EQ(1, handler->invocations.load());

    server->stop();
    server->join();
}

TEST(EvHttpServerAuthTest, no_verifier_wired_runs_handler) {
    auto handler = std::make_unique<AuthProbeHandler>(true);
    auto server = std::make_unique<EvHttpServer>(0, 1);
    server->register_handler(GET, "/probe", handler.get());
    // intentionally no set_auth_verifier()

    ASSERT_OK(server->start());
    int port = server->get_real_port();
    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/probe";

    HttpClient client;
    ASSERT_OK(client.init(url));
    client.set_method(GET);
    std::string resp;
    ASSERT_OK(client.execute(&resp));
    EXPECT_EQ("handler-ok", resp);
    EXPECT_EQ(1, handler->invocations.load());

    server->stop();
    server->join();
}

} // namespace starrocks
