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

package com.starrocks.connector.iceberg;

import com.starrocks.catalog.IcebergTable;
import com.starrocks.common.util.UUIDUtil;
import com.starrocks.connector.iceberg.io.IcebergCachingFileIO;
import com.starrocks.qe.ConnectContext;
import com.starrocks.qe.StmtExecutor;
import com.starrocks.server.GlobalStateMgr;
import com.starrocks.utframe.UtFrameUtils;
import mockit.Mock;
import mockit.MockUp;
import org.apache.iceberg.BaseTable;
import org.apache.iceberg.DataFiles;
import org.apache.iceberg.PartitionSpec;
import org.apache.iceberg.aws.s3.S3FileIOProperties;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.util.Map;

// Whole statements on tables whose own FileIO asks for SSE-C, in a catalog without any SSE-C setting.
public class IcebergSseCStatementTest {
    private static ConnectContext connectContext;

    @TempDir
    public static File warehouse;

    @BeforeAll
    public static void beforeClass() throws Exception {
        UtFrameUtils.createMinStarRocksCluster();
        connectContext = UtFrameUtils.createDefaultCtx();
        assertSucceeds("create external catalog sse_c_statement properties (\"type\" = \"iceberg\", "
                + "\"iceberg.catalog.type\" = \"hadoop\", \"iceberg.catalog.warehouse\" = \""
                + warehouse.toURI() + "\")");
        assertSucceeds("create database sse_c_statement.db");
    }

    @Test
    public void testRefusedCtasDropsOnlyTheTableThatItCreated() throws Exception {
        assertSucceeds("create table sse_c_statement.db.kept (a int)");
        requestSseC();

        Assertions.assertTrue(execute("create table sse_c_statement.db.refused as select 1 as a")
                .startsWith("Writing to Iceberg tables backed by SSE-C"), connectContext.getState().getErrorMessage());
        Assertions.assertFalse(tableExists("refused"));

        assertSucceeds("create table if not exists sse_c_statement.db.kept as select 1 as a");
        Assertions.assertTrue(tableExists("kept"));

        // The same connection, after the CTAS statements.
        Assertions.assertTrue(execute("drop table sse_c_statement.db.kept force")
                .contains("DROP TABLE is not supported on SSE-C"), connectContext.getState().getErrorMessage());
        Assertions.assertTrue(tableExists("kept"));
    }

    @Test
    public void testExplainOfSseCTableWithoutAwsAuthentication() throws Exception {
        assertSucceeds("create table sse_c_statement.db.scanned (a int)");
        assertSucceeds("create table sse_c_statement.db.no_files (a int)");
        ((IcebergTable) GlobalStateMgr.getCurrentState().getMetadataMgr()
                .getTable(connectContext, "sse_c_statement", "db", "scanned"))
                .getNativeTable().newAppend()
                .appendFile(DataFiles.builder(PartitionSpec.unpartitioned())
                        .withPath(warehouse.toURI() + "db/scanned/data/a.parquet")
                        .withFileSizeInBytes(10)
                        .withRecordCount(1)
                        .build())
                .commit();
        new MockUp<BaseTable>() {
            @Mock
            public String location() {
                return "s3://bucket/db/table";
            }
        };
        Assertions.assertTrue(UtFrameUtils.getFragmentPlan(connectContext,
                "select * from sse_c_statement.db.scanned").contains("IcebergScanNode"));
        assertSucceeds("explain select * from sse_c_statement.db.scanned");
        requestSseC();

        Assertions.assertTrue(execute("explain select * from sse_c_statement.db.scanned")
                        .contains("SSE-C encrypted S3 needs an AWS authentication method"),
                connectContext.getState().getErrorMessage());
        // Neither a table without data files nor a metadata table has a scan of the table itself.
        assertSucceeds("explain select * from sse_c_statement.db.no_files");
        assertSucceeds("explain select * from sse_c_statement.db.scanned$files");
    }

    private static void requestSseC() {
        new MockUp<IcebergCachingFileIO>() {
            @Mock
            public Map<String, String> properties() {
                return Map.of(S3FileIOProperties.SSE_TYPE, S3FileIOProperties.SSE_TYPE_CUSTOM);
            }
        };
    }

    private static boolean tableExists(String tableName) {
        return GlobalStateMgr.getCurrentState().getMetadataMgr()
                .tableExists(connectContext, "sse_c_statement", "db", tableName);
    }

    private static void assertSucceeds(String sql) throws Exception {
        Assertions.assertEquals("", execute(sql), sql);
    }

    // Returns the error of the statement, or an empty string.
    private static String execute(String sql) throws Exception {
        connectContext.getState().reset();
        connectContext.setQueryId(UUIDUtil.genUUID());
        connectContext.setThreadLocalInfo();
        new StmtExecutor(connectContext, UtFrameUtils.parseStmtWithNewParser(sql, connectContext)).execute();
        return connectContext.getState().isError() ? connectContext.getState().getErrorMessage() : "";
    }
}
