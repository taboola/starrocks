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
package com.starrocks.catalog;

import com.starrocks.common.AnalysisException;
import com.starrocks.common.DdlException;
import com.starrocks.connector.share.credential.AwsSseCUtil;
import com.starrocks.persist.AlterCatalogLog;
import com.starrocks.qe.ConnectContext;
import com.starrocks.qe.DDLStmtExecutor;
import com.starrocks.server.GlobalStateMgr;
import com.starrocks.sql.analyzer.Authorizer;
import com.starrocks.sql.ast.StatementBase;
import com.starrocks.sql.plan.ConnectorPlanTestBase;
import com.starrocks.utframe.UtFrameUtils;
import mockit.Expectations;
import mockit.Mocked;
import org.apache.ranger.plugin.service.RangerBasePlugin;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public class AlterCatalogTest {
    public static ConnectContext connectContext;

    @BeforeAll
    public static void beforeClass() throws Exception {
        UtFrameUtils.createMinStarRocksCluster();
        UtFrameUtils.setUpForPersistTest();

        // create connect context
        connectContext = UtFrameUtils.createDefaultCtx();
        ConnectorPlanTestBase.mockHiveCatalog(connectContext);
    }

    @AfterAll
    public static void teardown() throws Exception {
        UtFrameUtils.tearDownForPersisTest();
    }

    @Test
    public void testAlter(@Mocked RangerBasePlugin rangerPlugin) throws Exception {

        new Expectations() {
            {
                rangerPlugin.init();
                minTimes = 0;
            }
        };

        try {
            DDLStmtExecutor.execute(UtFrameUtils.parseStmtWithNewParser(
                    "alter catalog hive0 set (\"type\"  =  \"hudi\");",
                    connectContext), connectContext);
            Assertions.fail();
        } catch (AnalysisException e) {
        }

        try {
            DDLStmtExecutor.execute(UtFrameUtils.parseStmtWithNewParser(
                    "alter catalog hive0 set (\"hive.metastore.uris\"  =  \"xx\");",
                    connectContext), connectContext);
            Assertions.fail();
        } catch (DdlException e) {
        }

        DDLStmtExecutor.execute(UtFrameUtils.parseStmtWithNewParser(
                "alter catalog hive0 set (\"ranger.plugin.hive.service.name\"  =  \"hive0\");",
                connectContext), connectContext);
        DDLStmtExecutor.execute(UtFrameUtils.parseStmtWithNewParser(
                "alter catalog hive0 set (\"enable_cache_list_names\"  =  \"true\");",
                connectContext), connectContext);

        Map<String, Catalog> catalogMap = connectContext.getGlobalStateMgr().getCatalogMgr().getCatalogs();
        Catalog catalog = catalogMap.get("hive0");
        Map<String, String> properties = catalog.getConfig();
        Assertions.assertEquals("hive0", properties.get("ranger.plugin.hive.service.name"));
        Assertions.assertEquals("true", properties.get("enable_cache_list_names"));
    }

    @Test
    public void testReplay(@Mocked RangerBasePlugin rangerPlugin) throws Exception {
        new Expectations() {
            {
                rangerPlugin.init();
                minTimes = 0;
            }
        };

        Map<String, String> properties = new HashMap<>();
        properties.put("ranger.plugin.hive.service.name", "hive0");
        properties.put("enable_cache_list_names", "true");
        AlterCatalogLog log = new AlterCatalogLog("hive0", properties);
        GlobalStateMgr.getCurrentState().getCatalogMgr().replayAlterCatalog(log);

        Map<String, Catalog> catalogMap = connectContext.getGlobalStateMgr().getCatalogMgr().getCatalogs();
        Catalog catalog = catalogMap.get("hive0");
        properties = catalog.getConfig();
        Assertions.assertEquals("hive0", properties.get("ranger.plugin.hive.service.name"));
        Assertions.assertEquals("true", properties.get("enable_cache_list_names"));
    }

    @Test
    public void testRotateSseCKey() throws Exception {
        byte[] oldKey = "a".repeat(32).getBytes(StandardCharsets.UTF_8);
        byte[] secondKey = "b".repeat(32).getBytes(StandardCharsets.UTF_8);
        byte[] thirdKey = "c".repeat(32).getBytes(StandardCharsets.UTF_8);
        executeSql(String.format("create external catalog ice_sse properties (\"type\" = \"iceberg\", " +
                        "\"iceberg.catalog.type\" = \"hive\", \"hive.metastore.uris\" = \"thrift://127.0.0.1:9083\", " +
                        "\"aws.s3.access_key\" = \"ak\", \"aws.s3.secret_key\" = \"sk\", \"aws.s3.region\" = \"us-east-1\", " +
                        "\"aws.s3.sse.type\" = \"sse-c\", \"aws.s3.sse.customer_key\" = \"%s\", " +
                        "\"aws.s3.sse.customer_key_md5\" = \"%s\")",
                Base64.getEncoder().encodeToString(oldKey), AwsSseCUtil.computeMd5(oldKey)));
        Map<String, String> config = GlobalStateMgr.getCurrentState().getCatalogMgr().getCatalogByName("ice_sse").getConfig();

        // The stored MD5 still belongs to the old key.
        Exception error = Assertions.assertThrows(Exception.class, () -> executeSql(String.format(
                "alter catalog ice_sse set (\"aws.s3.sse.customer_key\" = \"%s\")",
                Base64.getEncoder().encodeToString(secondKey))));
        Assertions.assertTrue(error.getMessage().contains("aws.s3.sse.customer_key_md5"), error.getMessage());
        Assertions.assertTrue(error.getMessage().contains("ALTER CATALOG"), error.getMessage());
        Assertions.assertTrue(error.getMessage().contains("or to ''"), error.getMessage());
        Assertions.assertEquals(Base64.getEncoder().encodeToString(oldKey), config.get("aws.s3.sse.customer_key"));

        executeSql(String.format("alter catalog ice_sse set (\"aws.s3.sse.customer_key\" = \"%s\", " +
                "\"aws.s3.sse.customer_key_md5\" = \"\")", Base64.getEncoder().encodeToString(secondKey)));
        Assertions.assertEquals(Base64.getEncoder().encodeToString(secondKey), config.get("aws.s3.sse.customer_key"));

        executeSql(String.format("alter catalog ice_sse set (\"aws.s3.sse.customer_key\" = \"%s\", " +
                        "\"aws.s3.sse.customer_key_md5\" = \"%s\")",
                Base64.getEncoder().encodeToString(thirdKey), AwsSseCUtil.computeMd5(thirdKey)));
        Assertions.assertEquals(Base64.getEncoder().encodeToString(thirdKey), config.get("aws.s3.sse.customer_key"));

        executeSql("alter catalog ice_sse set (\"aws.s3.sse.type\" = \"none\")");
        Assertions.assertEquals("none", config.get("aws.s3.sse.type"));

        executeSql("drop catalog ice_sse");
    }

    private static void executeSql(String sql) throws Exception {
        DDLStmtExecutor.execute(UtFrameUtils.parseStmtWithNewParser(sql, connectContext), connectContext);
    }

    @Test
    public void testPriv() throws Exception {
        StatementBase stmt = UtFrameUtils.parseStmtWithNewParser(
                "alter catalog hive0 set (\"ranger.plugin.hive.service.name\"  =  \"hive0\");",
                connectContext);
        Authorizer.check(stmt, connectContext);

        connectContext.setCurrentUserIdentity(new UserIdentity("u1", "%"));
        try {
            Authorizer.check(stmt, connectContext);
            Assertions.fail();
        } catch (Exception e) {
            Assertions.assertTrue(e.getMessage().contains("Access denied"));
        }
    }
}
