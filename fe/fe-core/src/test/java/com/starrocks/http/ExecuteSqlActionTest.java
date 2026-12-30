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
package com.starrocks.http;

import com.starrocks.common.Config;
import com.starrocks.common.StarRocksException;
import com.starrocks.common.jmockit.Deencapsulation;
import com.starrocks.http.rest.ExecuteSqlAction;
import com.starrocks.metric.MetricRepo;
import com.starrocks.qe.ConnectContext;
import com.starrocks.qe.ConnectScheduler;
import com.starrocks.qe.StatementCredentialMaskingTest;
import com.starrocks.qe.StmtExecutor;
import com.starrocks.server.GlobalStateMgr;
import com.starrocks.service.ExecuteEnv;
import mockit.Mock;
import mockit.MockUp;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import org.awaitility.Awaitility;
import org.json.JSONObject;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.MethodOrderer.MethodName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static com.starrocks.qe.StatementCredentialMaskingTest.captureLogs;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@TestMethodOrder(MethodName.class)
public class ExecuteSqlActionTest extends StarRocksHttpTestCase {
    private static final String QUERY_EXECUTE_API = "/api/v1/catalogs/default_catalog/sql";

    @BeforeEach
    @Override
    public void setUp() throws Exception {
        setUpWithCatalog();
        Awaitility.await().atMost(5, TimeUnit.SECONDS)
                .until(() -> GlobalStateMgr.getCurrentState().getMetadataMgr()
                        .getDb(new ConnectContext(), "default_catalog", DB_NAME) != null);
    }

    @Override
    protected void doSetUp() throws Exception {
        MetricRepo.init();
        ExecuteEnv.setup();
    }

    @Test
    public void test1ExecuteSqlSuccess() throws Exception {
        RequestBody body =
                RequestBody.create(JSON, "{ \"query\" :  \"kill 1\" }");

        Request request = new Request.Builder()
                .get()
                .addHeader("Authorization", rootAuth)
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(body)
                .build();
        Response response = networkClient.newCall(request).execute();

        String respStr = Objects.requireNonNull(response.body()).string();
        String expected = "";
        Assertions.assertEquals(respStr, expected);

        body = RequestBody.create(JSON, "{ \"query\" :  \"show catalogs\" }");
        request = new Request.Builder()
                .get()
                .addHeader("Authorization", rootAuth)
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(body)
                .build();

        response = networkClient.newCall(request).execute();

        respStr = Objects.requireNonNull(response.body()).string();
        expected =
                "{\"meta\":[{\"name\":\"Catalog\",\"type\":\"varchar(256)\"},{\"name\":\"Type\",\"type\":\"varchar(20)\"}," +
                        "{\"name\":\"Comment\",\"type\":\"varchar(30)\"}]," +
                        "\"data\":[{\"Catalog\":\"default_catalog\",\"Type\":\"Internal\"," +
                        "\"Comment\":\"An internal catalog contains this cluster's self-managed tables.\"}]," +
                        "\"statistics\":{\"scanRows\":0,\"scanBytes\":0,\"returnRows\":1}}";
        Assertions.assertEquals(respStr, expected);

        body = RequestBody.create(JSON,
                "{ \"query\" :  \" explain select * from " + DB_NAME + "." + TABLE_NAME + ";\" }");
        request = new Request.Builder()
                .get()
                .addHeader("Authorization", rootAuth)
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(body)
                .build();
        response = networkClient.newCall(request).execute();
        respStr = Objects.requireNonNull(response.body()).string();
        expected = "{\"explain\":\"PLAN FRAGMENT 0\\n OUTPUT EXPRS:1: k1 | 2: k2\\n " +
                " PARTITION: RANDOM\\n\\n  RESULT SINK\\n\\n  0:OlapScanNode\\n  " +
                "   TABLE: testTbl\\n     PREAGGREGATION: OFF. Reason: None aggregate function\\n   " +
                "  partitions=1/1\\n     rollup: testIndex\\n     tabletRatio=1/1\\n     " +
                "tabletList=400\\n     cardinality=1\\n     avgRowSize=2.0\\n\"}";
        Assertions.assertEquals(respStr, expected);
    }

    @Test
    public void test2ExecuteSqlFail() throws IOException {
        RequestBody body =
                RequestBody.create(JSON, "{ \"query\": \" \" }");

        Request request = new Request.Builder()
                .get()
                .addHeader("Authorization", rootAuth)
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(body)
                .build();
        Response response = networkClient.newCall(request).execute();

        String respStr = Objects.requireNonNull(response.body()).string();
        Assertions.assertEquals(500, response.code());
        JSONObject jsonObject = new JSONObject(respStr);
        Assertions.assertEquals("FAILED", jsonObject.get("status").toString());
        Assertions.assertEquals("\"query can not be empty\"", jsonObject.get("msg").toString());

        body = RequestBody.create(JSON, "{ \"query\" :  \" desc " + DB_NAME + "." + TABLE_NAME + ";" +
                "select 1" + "  \" }");
        request = new Request.Builder()
                .get()
                .addHeader("Authorization", rootAuth)
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(body)
                .build();
        response = networkClient.newCall(request).execute();
        respStr = Objects.requireNonNull(response.body()).string();
        jsonObject = new JSONObject(respStr);
        Assertions.assertEquals("FAILED", jsonObject.get("status").toString());
        Assertions.assertEquals("http query does not support execute multiple query", jsonObject.get("msg").toString());

        body = RequestBody.create(JSON, "{ \"sql\" :  \" desc " + DB_NAME + "." + TABLE_NAME + " \"");
        request = new Request.Builder()
                .get()
                .addHeader("Authorization", rootAuth)
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(body)
                .build();
        response = networkClient.newCall(request).execute();
        respStr = Objects.requireNonNull(response.body()).string();
        jsonObject = new JSONObject(respStr);
        Assertions.assertEquals("FAILED", jsonObject.get("status").toString());
        Assertions.assertEquals("malformed json [ { \"sql\" :  \" desc testDb.testTbl \" ]",
                jsonObject.get("message").toString());

        body = RequestBody.create(JSON, "{ \"query\" :  \" drop table " + DB_NAME + "." + TABLE_NAME + " \" }");
        request = new Request.Builder()
                .get()
                .addHeader("Authorization", rootAuth)
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(body)
                .build();
        response = networkClient.newCall(request).execute();
        respStr = Objects.requireNonNull(response.body()).string();
        jsonObject = new JSONObject(respStr);
        Assertions.assertEquals("FAILED", jsonObject.get("status").toString());
        Assertions.assertEquals("http query only support SELECT, SHOW, EXPLAIN, DESC, KILL statement",
                jsonObject.get("msg").toString());

        body = RequestBody.create(JSON, "{ \"query\" :  \" select;\" }");
        request = new Request.Builder()
                .get()
                .addHeader("Authorization", rootAuth)
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(body)
                .build();
        response = networkClient.newCall(request).execute();
        respStr = Objects.requireNonNull(response.body()).string();
        jsonObject = new JSONObject(respStr);
        Assertions.assertEquals("FAILED", jsonObject.get("status").toString());
        Assertions.assertEquals(
                "Getting syntax error at line 1, column 7. Detail message: Unexpected input ';'," +
                        " the most similar input is {a legal identifier}.",
                jsonObject.get("msg").toString());

        body = RequestBody.create(JSON, "{ \"query\" :  \" select 1;\" }");
        request = new Request.Builder()
                .get()
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(body)
                .build();
        response = networkClient.newCall(request).execute();
        respStr = Objects.requireNonNull(response.body()).string();
        jsonObject = new JSONObject(respStr);
        Assertions.assertEquals("FAILED", jsonObject.get("status").toString());
        Assertions.assertEquals("Need auth information.",
                jsonObject.get("msg").toString());

        body = RequestBody.create(JSON, "{ \"query\" :  \" select 1;\", \"sessionVariables\":{\"timeout\":\"10\"}}");
        request = new Request.Builder()
                .get()
                .addHeader("Authorization", rootAuth)
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(body)
                .build();
        response = networkClient.newCall(request).execute();
        respStr = Objects.requireNonNull(response.body()).string();
        jsonObject = new JSONObject(respStr);
        Assertions.assertEquals("FAILED", jsonObject.get("status").toString());
        Assertions.assertTrue(jsonObject.get("msg").toString().contains("Unknown system variable"));
    }

    @Test
    public void testConnectionIdExhaustionReturnsServiceUnavailable() throws Exception {
        ExecuteEnv executeEnv = ExecuteEnv.getInstance();
        ConnectScheduler originalScheduler = executeEnv.getScheduler();
        ConnectScheduler exhaustedScheduler = mock(ConnectScheduler.class);
        when(exhaustedScheduler.getNextConnectionId()).thenThrow(
                new ConnectScheduler.ConnectionIdExhaustedException("No available connection ID"));
        Deencapsulation.setField(executeEnv, "scheduler", exhaustedScheduler);
        try {
            RequestBody body = RequestBody.create(JSON, "{ \"query\" : \"select 1\" }");
            Request request = new Request.Builder()
                    .get()
                    .addHeader("Authorization", rootAuth)
                    .url(BASE_URL + QUERY_EXECUTE_API)
                    .post(body)
                    .build();

            Response response = networkClient.newCall(request).execute();
            String responseBody = Objects.requireNonNull(response.body()).string();
            Assertions.assertEquals(503, response.code());
            Assertions.assertTrue(responseBody.contains("No available connection ID"));
        } finally {
            Deencapsulation.setField(executeEnv, "scheduler", originalScheduler);
        }
    }

    // Runs sql through the HTTP API and reads the whole response.
    private void runSql(String sql) throws IOException {
        Request request = new Request.Builder()
                .addHeader("Authorization", rootAuth)
                .url(BASE_URL + QUERY_EXECUTE_API)
                .post(RequestBody.create(new JSONObject().put("query", sql).toString(), JSON))
                .build();
        try (Response response = networkClient.newCall(request).execute()) {
            response.body().string();
        }
    }

    @ParameterizedTest
    @MethodSource("com.starrocks.qe.StatementCredentialMaskingTest#shownStatements")
    public void testFailedQueryWarningIsMasked(String sql, String shown) throws Throwable {
        AtomicReference<Exception> failure = new AtomicReference<>(new StarRocksException("mock"));
        new MockUp<StmtExecutor>() {
            @Mock
            public void execute() throws Exception {
                throw failure.get();
            }
        };
        List<String> messages = captureLogs(() -> runSql(sql), HttpConnectProcessor.class);
        Assertions.assertTrue(messages.contains("Process one query failed. SQL: " + shown + ", because."),
                messages.toString());

        failure.set(new IllegalStateException("mock"));
        messages = captureLogs(() -> runSql(sql), HttpConnectProcessor.class);
        Assertions.assertTrue(messages.contains("Process one query failed. SQL: " + shown + ", because unknown reason: "),
                messages.toString());
    }

    @ParameterizedTest
    @MethodSource("com.starrocks.qe.StatementCredentialMaskingTest#shownStatements")
    public void testPrintedSqlIsMasked(String sql, String shown) throws Throwable {
        new MockUp<StmtExecutor>() {
            @Mock
            public void execute() throws Exception {
                throw new StarRocksException("mock");
            }
        };
        boolean printSql = Config.enable_print_sql;
        Config.enable_print_sql = true;
        try {
            List<String> messages = captureLogs(() -> runSql(sql), ExecuteSqlAction.class);
            Assertions.assertTrue(messages.stream().anyMatch(m -> m.startsWith("Begin to execute sql")
                    && m.endsWith(", sql:" + shown)), messages.toString());
        } finally {
            Config.enable_print_sql = printSql;
        }
    }

    @ParameterizedTest
    @MethodSource("com.starrocks.qe.StatementCredentialMaskingTest#shownStatements")
    public void testClosedChannelWarningIsMasked(String sql, String shown) throws Throwable {
        new MockUp<StmtExecutor>() {
            @Mock
            public void execute() {
                HttpConnectContext context = (HttpConnectContext) ConnectContext.get();
                context.setSendDate(true);
                context.getState().setError("bad " + StatementCredentialMaskingTest.KEY);
            }
        };
        List<String> messages = new CopyOnWriteArrayList<>();
        captureLogs(messages, () -> {
            // The server closes the connection instead of responding, and logs the warning after that.
            Assertions.assertThrows(IOException.class, () -> runSql(sql));
            Awaitility.await().atMost(5, TimeUnit.SECONDS).until(
                    () -> messages.stream().anyMatch(m -> m.startsWith("http sql:Netty channel is closed")));
        }, ExecuteSqlAction.class);
        Assertions.assertTrue(messages.stream().anyMatch(m -> m.startsWith("http sql:Netty channel is closed")
                && m.endsWith(", query:" + shown + ", reason:"
                + (sql.equals(shown) ? "bad " + StatementCredentialMaskingTest.KEY : ""))), messages.toString());
    }
}
