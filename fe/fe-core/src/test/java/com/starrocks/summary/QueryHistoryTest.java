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

package com.starrocks.summary;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.starrocks.planner.DescriptorTable;
import com.starrocks.planner.FileScanNode;
import com.starrocks.qe.ConnectContext;
import com.starrocks.qe.SessionVariable;
import com.starrocks.qe.StmtExecutor;
import com.starrocks.sql.StatementPlanner;
import com.starrocks.sql.ast.StatementBase;
import com.starrocks.sql.parser.SqlParser;
import com.starrocks.sql.plan.ExecPlan;
import com.starrocks.utframe.StarRocksAssert;
import com.starrocks.utframe.UtFrameUtils;
import mockit.Mock;
import mockit.MockUp;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class QueryHistoryTest {
    private static String originSqlOf(String sql) {
        ConnectContext context = mock(ConnectContext.class, RETURNS_DEEP_STUBS);
        when(context.getExecutor().getOriginStmtInString()).thenReturn(sql);
        return new QueryHistory(context, mock(ExecPlan.class, RETURNS_DEEP_STUBS)).getOriginSQL();
    }

    @Test
    public void testOriginSqlIsMasked() {
        Assertions.assertEquals("SELECT * FROM FILES(\"aws.s3.secret_key\" = \"***\")",
                originSqlOf("SELECT * FROM FILES(\"aws.s3.secret_key\" = \"Zq7Xw9Kv3Jm5Ry1D\")"));
    }

    // Plan capture parses the stored text again.
    @Test
    public void testOriginSqlStillParses() {
        String sql = "SELECT * FROM t WHERE 'password' = event_type AND tenant_id = 42";
        Assertions.assertEquals(sql, originSqlOf(sql));
        String join = "SELECT * FROM t a JOIN t b ON 'password' = 'password' AND a.tenant_id = b.tenant_id";
        Assertions.assertEquals(join, originSqlOf(join));
        String masked = originSqlOf("SELECT * FROM FILES(\"aws.s3.secret_key\" = \"Zq7Xw9Kv3Jm5Ry1D\") f "
                + "JOIN t ON f.k = t.k");
        Assertions.assertFalse(masked.contains("Zq7Xw9Kv3Jm5Ry1D"), masked);
        Assertions.assertDoesNotThrow(() -> SqlParser.parse(masked, new SessionVariable()), masked);
    }

    // Besides the statement, a history row holds its digest and plan.
    @Test
    public void testDigestAndPlanHoldNoSecret() throws Exception {
        String secret = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        String token = "Hy2Nf6Tb4Gd8Lc0S";
        UtFrameUtils.createMinStarRocksCluster();
        ConnectContext context = UtFrameUtils.createDefaultCtx();
        new StarRocksAssert(context).withDatabase("test").useDatabase("test")
                .withTable("CREATE TABLE t (k VARCHAR(20), v INT) DISTRIBUTED BY HASH(v) BUCKETS 1 "
                        + "PROPERTIES (\"replication_num\" = \"1\")");
        // The fake path has no files to plan a scan of.
        new MockUp<FileScanNode>() {
            @Mock
            public void init(DescriptorTable descTable) {
            }

            @Mock
            public void finalizeStats() {
            }
        };
        for (String sql : List.of(
                "SELECT * FROM FILES(\"path\" = \"fake://bucket/dir/*\", \"format\" = \"parquet\", "
                        + "\"aws.s3.secret_key\" = \"" + secret + "\", \"aws.s3.session_token\" = \"" + token + "\")",
                "SELECT * FROM FILES(\"path\" = \"fake://bucket/dir/*\", \"format\" = \"parquet\", "
                        + "\"aws.s3.sse.type\" = \"sse-c\", \"aws.s3.sse.customer_key\" = \"" + secret + "\")",
                "SELECT * FROM t WHERE 'aws.s3.secret_key' = '" + secret + "'",
                "SELECT * FROM t WHERE 'aws.s3.secret_key' = '" + secret + "' OR k = 'x'")) {
            context.setThreadLocalInfo();
            StatementBase statement = SqlParser.parse(sql, context.getSessionVariable()).get(0);
            context.setExecutor(new StmtExecutor(context, statement));
            JsonObject history = JsonParser.parseString(
                    new QueryHistory(context, StatementPlanner.plan(statement, context)).toJSON()).getAsJsonObject();
            for (String field : List.of("sql_digest", "plan")) {
                String value = history.get(field).getAsString();
                Assertions.assertFalse(value.isEmpty(), field);
                Assertions.assertFalse(value.contains(secret), value);
                Assertions.assertFalse(value.contains(token), value);
            }
        }
    }
}
