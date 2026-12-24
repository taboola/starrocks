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

#include <event2/bufferevent.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "http/http_channel.h"
#include "http/http_client.h"
#include "http/http_handler.h"
#include "http/http_method.h"
#include "http/http_request.h"
#include "testutil/assert.h"
#include "testutil/sync_point.h"
#include "util/countdown_latch.h"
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

    // Round-trip a request against each server before tearing down.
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

    // Make sure the workers have entered dispatch before stop().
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

static constexpr std::chrono::seconds kTimeout{30};

// On timeout, leaves the server and its dependencies alive for the join thread.
static bool join_and_delete(EvHttpServer* server, std::shared_ptr<void> keep_alive = nullptr) {
    auto joined = std::make_shared<CountDownLatch>(1);
    std::thread([server, joined, keep_alive] {
        server->join();
        joined->count_down();
    }).detach();
    if (!joined->wait_for(kTimeout)) {
        return false;
    }
    delete server;
    return true;
}

// Parks a worker until the test releases it.
struct Gate {
    CountDownLatch held{1};
    CountDownLatch released{1};

    void hold() {
        held.count_down();
        released.wait();
    }
};

static int connect_loopback(int fd, int port) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
}

// stop() right after start() must not leave any worker running, whatever stage of setup it had
// reached. The workers are not synchronised with stop() here, so this relies on timing.
TEST_F(EvHttpServerTest, stop_right_after_start) {
    for (int i = 0; i < 50; ++i) {
        auto* server = new EvHttpServer(0, 4);
        ASSERT_OK(server->start());
        server->stop();
        ASSERT_TRUE(join_and_delete(server));
    }
}

// Runs stop() while `held_worker` is held at `held_point`, then requires every listener to be shut down once the
// workers exited and join() not to close a foreign fd. `expect_own_listener` rules out the dup fallback.
static void verify_stop_with_held_worker(const char* held_point, int num_workers, int held_worker,
                                         bool expect_own_listener) {
    // Shared with the sync point callbacks, which can outlive the test if join() hangs.
    struct State {
        Gate gate;
        std::mutex mutex;
        std::vector<int> foreign_fds;
        std::map<int, bool> own_listener; // worker -> has its own SO_REUSEPORT listener
        std::atomic<bool> held_worker_dispatched{false};
        int port = 0;
        int connect_errno = 0;
    };
    auto state = std::make_shared<State>();

    SyncPoint::GetInstance()->SetCallBack("EvHttpServer::worker:listener_selected", [state](void* arg) {
        const auto* choice = static_cast<std::pair<int, bool>*>(arg);
        std::lock_guard<std::mutex> l(state->mutex);
        state->own_listener[choice->first] = choice->second;
    });
    const bool held_before_publish = std::strcmp(held_point, "EvHttpServer::worker:before_publish") == 0;
    if (held_before_publish) {
        SyncPoint::GetInstance()->SetCallBack("EvHttpServer::worker:before_dispatch", [state, held_worker](void* arg) {
            if (*static_cast<int*>(arg) == held_worker) state->held_worker_dispatched = true;
        });
    }
    SyncPoint::GetInstance()->SetCallBack(held_point, [state, held_worker](void* arg) {
        if (*static_cast<int*>(arg) == held_worker) state->gate.hold();
    });
    SyncPoint::GetInstance()->SetCallBack("EvHttpServer::join:before_evhttp_free", [state, num_workers](void*) {
        std::lock_guard<std::mutex> l(state->mutex);
        const int probe = ::socket(AF_INET, SOCK_STREAM, 0);
        state->connect_errno = connect_loopback(probe, state->port) == 0 ? 0 : errno;
        ::close(probe);
        for (int i = 0; i < num_workers + 1; ++i) {
            int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            if (fd >= 0) state->foreign_fds.push_back(fd);
        }
    });
    SyncPoint::GetInstance()->EnableProcessing();
    EvHttpServer* server = nullptr;
    DeferOp defer([&]() {
        state->gate.released.count_down();
        SyncPoint::GetInstance()->DisableProcessing();
        if (server != nullptr) {
            server->stop();
            EXPECT_TRUE(join_and_delete(server, state));
        }
        SyncPoint::GetInstance()->ClearCallBack(held_point);
        SyncPoint::GetInstance()->ClearCallBack("EvHttpServer::worker:before_dispatch");
        SyncPoint::GetInstance()->ClearCallBack("EvHttpServer::worker:listener_selected");
        SyncPoint::GetInstance()->ClearCallBack("EvHttpServer::join:before_evhttp_free");
    });

    server = new EvHttpServer(0, num_workers);
    ASSERT_OK(server->start());
    ASSERT_TRUE(state->gate.held.wait_for(kTimeout));
    {
        std::lock_guard<std::mutex> l(state->mutex);
        // The listener is selected before any held point, so the entry exists by now.
        ASSERT_EQ(1, state->own_listener.count(held_worker));
        EXPECT_EQ(expect_own_listener, state->own_listener[held_worker]);
    }

    state->port = server->get_real_port();
    server->stop();
    state->gate.released.count_down();
    ASSERT_TRUE(join_and_delete(std::exchange(server, nullptr)));
    if (held_before_publish) {
        EXPECT_FALSE(state->held_worker_dispatched);
    }

    std::lock_guard<std::mutex> l(state->mutex);
    EXPECT_EQ(ECONNREFUSED, state->connect_errno) << "a listener is still open after the workers exited";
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

class StopProbeHandler : public HttpHandler {
public:
    bool request_will_be_read_progressively() override { return progressive; }

    int on_header(HttpRequest* req) override {
        ++headers;
        auto* connection = evhttp_request_get_connection(req->get_evhttp_request());
        base = evhttp_connection_get_base(connection);
        req->set_handler_ctx(this);
        bufferevent_setwatermark(evhttp_connection_get_bufferevent(connection), EV_READ, body_size, 0);
        header_done.count_down();
        return 0;
    }

    void on_chunk_data(HttpRequest* req) override {
        ++chunks;
        if (chunk_hook) chunk_hook();
    }

    void handle(HttpRequest* req) override {
        ++handles;
        if (handle_hook) handle_hook();
        HttpChannel::send_reply(req, "ok");
    }

    void free_handler_ctx(void*) override { ++frees; }

    bool progressive = false;
    std::function<void()> chunk_hook;
    std::function<void()> handle_hook;
    std::atomic<size_t> body_size{0};

    std::atomic<int> headers{0};
    std::atomic<int> chunks{0};
    std::atomic<int> handles{0};
    std::atomic<int> frees{0};
    CountDownLatch header_done{1};
    struct event_base* base = nullptr;
};

class EvHttpServerStopTest : public ::testing::Test {
protected:
    // Shared with the sync point callbacks and the join thread, which can outlive the test if join() hangs.
    struct State {
        Gate gate;
        StopProbeHandler handler;
        std::atomic<int> verifier_calls{0};
        std::atomic<int> queued_runs{0};

        // Called on the worker, so the event is queued behind the one in progress.
        void queue_event() {
            EXPECT_EQ(0, event_base_once(
                                 handler.base, -1, EV_TIMEOUT,
                                 [](evutil_socket_t, short, void* runs) { ++*static_cast<std::atomic<int>*>(runs); },
                                 &queued_runs, nullptr));
        }
    };

    void TearDown() override {
        _state->gate.released.count_down();
        if (_server != nullptr) {
            _server->stop();
            join();
        }
        SyncPoint::GetInstance()->DisableProcessing();
        SyncPoint::GetInstance()->ClearCallBack("EvHttpServer::callback:before_stop_check");
        if (_client >= 0) ::close(_client);
    }

    void start() {
        SyncPoint::GetInstance()->EnableProcessing();

        _server = new EvHttpServer(0, 1);
        ASSERT_TRUE(_server->register_handler(POST, "/stop", &_state->handler));
        _server->set_auth_verifier(
                [state = _state](HttpRequest*,
                                 HttpHandler::RequiredPrivilege) -> std::optional<EvHttpServer::AuthVerifyFailure> {
                    ++state->verifier_calls;
                    return std::nullopt;
                });
        ASSERT_OK(_server->start());

        _client = ::socket(AF_INET, SOCK_STREAM, 0);
        ASSERT_GE(_client, 0);
        const timeval timeout{kTimeout.count(), 0};
        ASSERT_EQ(0, ::setsockopt(_client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
        ASSERT_EQ(0, connect_loopback(_client, _server->get_real_port()));
    }

    // Holds the worker when it is about to run `wrapper`, after `before_hold` ran on it.
    void hold_at_callback(const char* wrapper, std::function<void()> before_hold = nullptr) {
        SyncPoint::GetInstance()->SetCallBack("EvHttpServer::callback:before_stop_check",
                                              [state = _state, wrapper, before_hold](void* arg) {
                                                  if (std::strcmp(static_cast<char*>(arg), wrapper) != 0) return;
                                                  if (before_hold) before_hold();
                                                  state->gate.hold();
                                              });
    }

    void send_bytes(const std::string& bytes) {
        ASSERT_EQ(bytes.size(), ::send(_client, bytes.data(), bytes.size(), 0));
    }

    // The body is sent once the headers were processed; the read watermark makes libevent parse it in one event.
    void send_headers_then_body(const std::string& framing, const std::string& body) {
        _state->handler.body_size = body.size();
        ASSERT_NO_FATAL_FAILURE(send_bytes("POST /stop HTTP/1.1\r\n" + framing + "\r\n\r\n"));
        ASSERT_TRUE(_state->handler.header_done.wait_for(kTimeout));
        send_bytes(body);
    }

    void stop_while_held() {
        ASSERT_TRUE(_state->gate.held.wait_for(kTimeout));
        _server->stop();
        _state->gate.released.count_down();
    }

    void join() { ASSERT_TRUE(join_and_delete(std::exchange(_server, nullptr), _state)); }

    void expect_closed_by_worker() {
        char byte;
        const ssize_t received = ::recv(_client, &byte, 1, 0);
        EXPECT_TRUE(received == 0 || (received < 0 && errno == ECONNRESET))
                << "the connection is not closed, recv returned " << received;
    }

    void verify_request_dropped_by_worker(const char* wrapper, const std::string& framing, const std::string& body,
                                          int expected_chunks) {
        ASSERT_NO_FATAL_FAILURE(start());
        hold_at_callback(wrapper);
        ASSERT_NO_FATAL_FAILURE(send_headers_then_body(framing, body));
        ASSERT_NO_FATAL_FAILURE(stop_while_held());
        expect_closed_by_worker();
        EXPECT_EQ(1, _state->handler.frees);

        ASSERT_NO_FATAL_FAILURE(join());
        EXPECT_EQ(0, _state->handler.handles);
        EXPECT_EQ(1, _state->handler.frees);
        EXPECT_EQ(expected_chunks, _state->handler.chunks);
    }

    std::shared_ptr<State> _state = std::make_shared<State>();
    EvHttpServer* _server = nullptr;
    int _client = -1;
};

TEST_F(EvHttpServerStopTest, stop_before_header_callback) {
    ASSERT_NO_FATAL_FAILURE(start());
    hold_at_callback("on_header");
    ASSERT_NO_FATAL_FAILURE(send_bytes("POST /stop HTTP/1.1\r\nContent-Length: 0\r\n\r\n"));
    ASSERT_NO_FATAL_FAILURE(stop_while_held());
    expect_closed_by_worker();

    ASSERT_NO_FATAL_FAILURE(join());
    EXPECT_EQ(0, _state->verifier_calls);
    EXPECT_EQ(0, _state->handler.headers);
    EXPECT_EQ(0, _state->handler.handles);
}

TEST_F(EvHttpServerStopTest, stop_before_request_callback) {
    verify_request_dropped_by_worker("on_request", "Content-Length: 5", "hello", 0);
}

TEST_F(EvHttpServerStopTest, stop_after_last_chunk_drops_request) {
    _state->handler.progressive = true;
    verify_request_dropped_by_worker("on_request", "Content-Length: 1", "x", 1);
}

TEST_F(EvHttpServerStopTest, stop_before_chunk_callback_content_length) {
    _state->handler.progressive = true;
    verify_request_dropped_by_worker("on_chunked", "Content-Length: 5", "hello", 0);
}

TEST_F(EvHttpServerStopTest, stop_before_chunk_callback_chunked_encoding) {
    _state->handler.progressive = true;
    verify_request_dropped_by_worker("on_chunked", "Transfer-Encoding: chunked",
                                     "5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n", 0);
}

TEST_F(EvHttpServerStopTest, stop_during_handler_skips_queued_events) {
    // Avoids a reference cycle with the hook.
    _state->handler.handle_hook = [state = _state.get()] {
        state->queue_event();
        state->gate.hold();
    };
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(send_headers_then_body("Content-Length: 5", "hello"));
    ASSERT_NO_FATAL_FAILURE(stop_while_held());
    ASSERT_NO_FATAL_FAILURE(join());

    EXPECT_EQ(1, _state->handler.handles);
    EXPECT_EQ(0, _state->queued_runs);
}

// The body is incomplete, so no other callback runs in the libevent event that is skipped.
TEST_F(EvHttpServerStopTest, stop_before_chunk_callback_skips_queued_events) {
    _state->handler.progressive = true;
    ASSERT_NO_FATAL_FAILURE(start());
    hold_at_callback("on_chunked", [state = _state.get()] { state->queue_event(); });
    ASSERT_NO_FATAL_FAILURE(send_headers_then_body("Content-Length: 10", "hello"));
    ASSERT_NO_FATAL_FAILURE(stop_while_held());
    ASSERT_NO_FATAL_FAILURE(join());

    EXPECT_EQ(0, _state->queued_runs);
    EXPECT_EQ(0, _state->handler.chunks);
    EXPECT_EQ(0, _state->handler.handles);
    EXPECT_EQ(1, _state->handler.frees);
}

TEST_F(EvHttpServerStopTest, stop_during_last_chunk_finishes_request) {
    _state->handler.progressive = true;
    _state->handler.chunk_hook = [state = _state.get()] { state->gate.hold(); };
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(send_headers_then_body("Content-Length: 1", "x"));
    ASSERT_NO_FATAL_FAILURE(stop_while_held());
    ASSERT_NO_FATAL_FAILURE(join());

    EXPECT_EQ(1, _state->handler.chunks);
    EXPECT_EQ(1, _state->handler.handles);
    EXPECT_EQ(1, _state->handler.frees);
}

// A wake pipe that cannot be created fails start() after _bind() opened the listener. join() is
// not called then, so start() itself must release the listener: connecting to the port must be refused.
TEST_F(EvHttpServerTest, start_failure_releases_listener) {
    SyncPoint::GetInstance()->SetCallBack("EvHttpServer::start:inject_wake_pipe_failure",
                                          [](void* arg) { *static_cast<bool*>(arg) = true; });
    SyncPoint::GetInstance()->EnableProcessing();
    DeferOp defer([&]() {
        SyncPoint::GetInstance()->DisableProcessing();
        SyncPoint::GetInstance()->ClearCallBack("EvHttpServer::start:inject_wake_pipe_failure");
    });

    EvHttpServer server(0, 4);
    const Status st = server.start();
    ASSERT_FALSE(st.ok());
    EXPECT_NE(std::string::npos, st.message().find("wake pipe")) << st.to_string();
    const int port = server.get_real_port();
    ASSERT_GT(port, 0);

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(fd, 0);
    const int rc = connect_loopback(fd, port);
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
