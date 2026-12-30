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

package com.starrocks.sql.optimizer.dump;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.starrocks.catalog.View;
import com.starrocks.common.Config;
import com.starrocks.qe.ConnectContext;
import com.starrocks.qe.StatementCredentialMaskingTest;
import com.starrocks.sql.analyzer.Analyzer;
import com.starrocks.sql.ast.StatementBase;
import com.starrocks.sql.parser.SqlParser;
import com.starrocks.utframe.StarRocksAssert;
import com.starrocks.utframe.UtFrameUtils;
import mockit.Mock;
import mockit.MockUp;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class QueryDumpSerializerTest {
    private static final String SECRET = "Zq7Xw9Kv3Jm5Ry1D";
    // Not one of the keys that PrintableMap hides
    private static final String TOKEN = "Hy2Nf6Tb4Gd8Lc0S";
    private static final String QUERY = "SELECT * FROM FILES(\"path\" = \"fake://some_bucket/some_path/*\", "
            + "\"format\" = \"parquet\", \"aws.s3.secret_key\" = \"" + SECRET + "\", "
            + "\"aws.s3.session_token\" = \"" + TOKEN + "\")";
    // "password" is a plain value here, not the name of a property
    private static final String QUERY_WITHOUT_SECRET =
            "SELECT * FROM t WHERE 'password' = event_type AND tenant_id = 42";

    private static ConnectContext connectContext;

    @BeforeAll
    public static void beforeClass() throws Exception {
        UtFrameUtils.createMinStarRocksCluster();
        connectContext = UtFrameUtils.createDefaultCtx();
        StarRocksAssert starRocksAssert = new StarRocksAssert(connectContext);
        starRocksAssert.withDatabase("test").useDatabase("test");
        starRocksAssert.withTable("CREATE TABLE t (event_type VARCHAR(20), tenant_id INT) "
                + "DISTRIBUTED BY HASH(tenant_id) BUCKETS 1 PROPERTIES (\"replication_num\" = \"1\")");
    }

    private static QueryDumpInfo dumpInfoOf(String query, String viewDef) {
        connectContext.setThreadLocalInfo();
        StatementBase statement = SqlParser.parse(query, connectContext.getSessionVariable()).get(0);
        Analyzer.analyze(statement, connectContext);
        QueryDumpInfo dumpInfo = new QueryDumpInfo(connectContext);
        dumpInfo.setOriginStmt(query);
        dumpInfo.setStatement(statement);
        View view = new View(1L, "v", new ArrayList<>());
        view.setInlineViewDefWithSqlMode(viewDef, 0);
        dumpInfo.addView("test", view);
        return dumpInfo;
    }

    private static String toJson(QueryDumpInfo dumpInfo) {
        return new GsonBuilder().registerTypeAdapter(QueryDumpInfo.class, new QueryDumpSerializer()).create()
                .toJson(dumpInfo, QueryDumpInfo.class);
    }

    // Returns the JSON of a dump of QUERY, after checking that the statement is masked there only.
    private static JsonObject dump(boolean desensitized) {
        QueryDumpInfo dumpInfo = dumpInfoOf(QUERY, QUERY);
        dumpInfo.setDesensitizedInfo(desensitized);
        String json = toJson(dumpInfo);
        Assertions.assertFalse(json.contains(SECRET), json);
        Assertions.assertFalse(json.contains(TOKEN), json);
        // It is parsed again, so it stays as it is in memory.
        Assertions.assertEquals(QUERY, dumpInfo.getOriginStmt());
        JsonObject dumpJson = new GsonBuilder().create().fromJson(json, JsonObject.class);
        Assertions.assertTrue(dumpJson.get("statement").getAsString().contains("***"), json);
        assertParses(dumpJson);
        return dumpJson;
    }

    // A dump is replayed by parsing its statement and views again.
    private static void assertParses(JsonObject dumpJson) {
        QueryDumpInfo replayed = new GsonBuilder()
                .registerTypeAdapter(QueryDumpInfo.class, new QueryDumpDeserializer()).create()
                .fromJson(dumpJson, QueryDumpInfo.class);
        List<String> statements = new ArrayList<>(replayed.getCreateViewStmtMap().values());
        Assertions.assertFalse(statements.isEmpty(), dumpJson.toString());
        statements.add(replayed.getOriginStmt());
        for (String sql : statements) {
            Assertions.assertDoesNotThrow(() -> SqlParser.parse(sql, connectContext.getSessionVariable()), sql);
        }
    }

    @Test
    public void testStatementWithoutSecretIsUnchanged() {
        for (boolean desensitized : new boolean[] {false, true}) {
            QueryDumpInfo dumpInfo = dumpInfoOf(QUERY_WITHOUT_SECRET, QUERY_WITHOUT_SECRET);
            dumpInfo.setDesensitizedInfo(desensitized);
            JsonObject dumpJson = new GsonBuilder().create().fromJson(toJson(dumpInfo), JsonObject.class);
            Assertions.assertTrue(dumpJson.get("exception").getAsJsonArray().isEmpty(), dumpJson.toString());
            assertParses(dumpJson);
            if (!desensitized) {
                Assertions.assertEquals(QUERY_WITHOUT_SECRET, dumpJson.get("statement").getAsString());
                Assertions.assertEquals(QUERY_WITHOUT_SECRET,
                        dumpJson.getAsJsonObject("view_meta").get("test.v").getAsString());
            }
        }
    }

    @Test
    public void testComparisonWithCredentialNameIsKept() {
        String sql = "SELECT * FROM t WHERE 'password' = 'password' AND tenant_id = 42";
        JsonObject dumpJson = new GsonBuilder().create().fromJson(toJson(dumpInfoOf(sql, sql)), JsonObject.class);
        Assertions.assertEquals(sql, dumpJson.get("statement").getAsString());
        Assertions.assertEquals(sql, dumpJson.getAsJsonObject("view_meta").get("test.v").getAsString());
    }

    // A parser message can quote a secret where nothing marks it as one.
    @Test
    public void testExceptionsOfMaskedStatementAreEmpty() {
        QueryDumpInfo dumpInfo = dumpInfoOf(QUERY, "SELECT 1");
        dumpInfo.addException("Unexpected input '" + SECRET + "'");
        String json = toJson(dumpInfo);
        Assertions.assertFalse(json.contains(SECRET), json);
        Assertions.assertEquals("[\"\"]",
                new GsonBuilder().create().fromJson(json, JsonObject.class).get("exception").toString());
    }

    @Test
    public void testExceptionsOfOtherStatementsAreKept() {
        for (String sql : List.of("SELECT * FROM t", QUERY_WITHOUT_SECRET)) {
            QueryDumpInfo dumpInfo = dumpInfoOf(sql, "SELECT 1");
            dumpInfo.addException("failed");
            Assertions.assertEquals("[\"failed\"]",
                    new GsonBuilder().create().fromJson(toJson(dumpInfo), JsonObject.class).get("exception").toString());
        }
    }

    // A replay plans the saved statement, which must give the same plan.
    @Test
    public void testSavedStatementKeepsThePlan() throws Exception {
        for (String sql : List.of(
                "SELECT IF('password' = 'password', 1, 0)",
                "SELECT * FROM TABLE(generate_series(start => 'password' = 'password', end => 3))",
                "SELECT * FROM TABLE(generate_series('password' = 'password', 3))",
                "SELECT IF('password' = 'password', 1, 0) "
                        + "FROM TABLE(generate_series(IF('password' = 'password', 1, 2), 3))",
                "SELECT IF('password' = 'password', 1, 0) "
                        + "FROM TABLE(generate_series(IF(NOT 'password' = 'password', 2, 1), 3))")) {
            String saved = new GsonBuilder().create()
                    .fromJson(toJson(dumpInfoOf(sql, sql)), JsonObject.class).get("statement").getAsString();
            Assertions.assertEquals(sql, saved);
            Assertions.assertEquals(UtFrameUtils.getFragmentPlan(connectContext, sql),
                    UtFrameUtils.getFragmentPlan(connectContext, saved));
        }
    }

    // Such a statement fails in analysis, and its dump is written then.
    @Test
    public void testDumpOfMistypedFilesHasNoErrorText() {
        for (String value : List.of("\"" + SECRET + "\"", SECRET)) {
            QueryDumpInfo dumpInfo = dumpInfoOf("SELECT * FROM t", "SELECT 1");
            dumpInfo.setOriginStmt("SELECT * FROM FILE(\"aws.s3.secret_key\" = " + value + ")");
            dumpInfo.addException("failed on " + SECRET);
            JsonObject dumpJson = new GsonBuilder().create().fromJson(toJson(dumpInfo), JsonObject.class);
            Assertions.assertEquals("[\"\"]", dumpJson.get("exception").toString());
            // A quoted value is masked in the statement too.
            Assertions.assertFalse(dumpJson.get("statement").getAsString().contains("\"" + SECRET), dumpJson.toString());
        }
    }

    @Test
    public void testStatementIsMasked() {
        Assertions.assertFalse(Config.enable_desensitize_query_dump);
        Assertions.assertTrue(dump(false).get("statement").getAsString().startsWith("SELECT * FROM FILES(\"path\" = "));
    }

    @Test
    public void testDesensitizedStatementIsMasked() {
        JsonObject dumpJson = dump(true);
        Assertions.assertTrue(dumpJson.get("exception").getAsJsonArray().isEmpty(), dumpJson.toString());
    }

    @Test
    public void testStatementIsMaskedWhenDesensitizingFails() throws Throwable {
        new MockUp<DesensitizedSQLBuilder>() {
            @Mock
            public String desensitizeSQL(StatementBase statement, Map<String, String> dictionary) {
                throw new IllegalStateException("bad " + SECRET);
            }
        };
        String logs = StatementCredentialMaskingTest.captureLogsWithTraces(
                () -> Assertions.assertFalse(dump(true).get("exception").getAsJsonArray().isEmpty()),
                QueryDumpSerializer.class);
        Assertions.assertTrue(logs.contains("failed to desensitize content"), logs);
        Assertions.assertFalse(logs.contains("bad " + SECRET), logs);
    }
}
