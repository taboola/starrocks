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
import com.starrocks.sql.analyzer.Analyzer;
import com.starrocks.sql.ast.StatementBase;
import com.starrocks.sql.parser.SqlParser;
import com.starrocks.utframe.UtFrameUtils;
import mockit.Mock;
import mockit.MockUp;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Map;

public class QueryDumpSerializerTest {
    private static final String SECRET = "Zq7Xw9Kv3Jm5Ry1D";
    // Not one of the keys that PrintableMap hides
    private static final String TOKEN = "Hy2Nf6Tb4Gd8Lc0S";
    private static final String QUERY = "SELECT * FROM FILES(\"path\" = \"fake://some_bucket/some_path/*\", "
            + "\"format\" = \"parquet\", \"aws.s3.secret_key\" = \"" + SECRET + "\", "
            + "\"aws.s3.session_token\" = \"" + TOKEN + "\")";

    private static ConnectContext connectContext;

    @BeforeAll
    public static void beforeClass() throws Exception {
        UtFrameUtils.createMinStarRocksCluster();
        connectContext = UtFrameUtils.createDefaultCtx();
    }

    // Returns the JSON of a dump of QUERY, after checking that the statement is masked there only.
    private static JsonObject dump(boolean desensitized) {
        connectContext.setThreadLocalInfo();
        StatementBase statement = SqlParser.parse(QUERY, connectContext.getSessionVariable()).get(0);
        Analyzer.analyze(statement, connectContext);
        QueryDumpInfo dumpInfo = new QueryDumpInfo(connectContext);
        dumpInfo.setOriginStmt(QUERY);
        dumpInfo.setStatement(statement);
        View view = new View(1L, "v", new ArrayList<>());
        view.setInlineViewDefWithSqlMode("SELECT 'aws.s3.secret_key' = '" + SECRET + "'", 0);
        dumpInfo.addView("test", view);
        dumpInfo.setDesensitizedInfo(desensitized);
        String json = new GsonBuilder().registerTypeAdapter(QueryDumpInfo.class, new QueryDumpSerializer()).create()
                .toJson(dumpInfo, QueryDumpInfo.class);
        Assertions.assertFalse(json.contains(SECRET), json);
        Assertions.assertFalse(json.contains(TOKEN), json);
        // It is parsed again, so it stays as it is in memory.
        Assertions.assertEquals(QUERY, dumpInfo.getOriginStmt());
        JsonObject dumpJson = new GsonBuilder().create().fromJson(json, JsonObject.class);
        Assertions.assertTrue(dumpJson.get("statement").getAsString().contains("***"), json);
        return dumpJson;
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
    public void testStatementIsMaskedWhenDesensitizingFails() {
        new MockUp<DesensitizedSQLBuilder>() {
            @Mock
            public String desensitizeSQL(StatementBase statement, Map<String, String> dictionary) {
                throw new IllegalStateException("mock");
            }
        };
        Assertions.assertFalse(dump(true).get("exception").getAsJsonArray().isEmpty());
    }
}
