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

import com.google.common.collect.Lists;
import com.google.common.collect.Maps;
import com.starrocks.catalog.Database;
import com.starrocks.catalog.IcebergTable;
import com.starrocks.catalog.TableName;
import com.starrocks.connector.exception.StarRocksConnectorException;
import com.starrocks.ha.FrontendNodeType;
import com.starrocks.qe.ConnectContext;
import com.starrocks.server.GlobalStateMgr;
import com.starrocks.server.NodeMgr;
import com.starrocks.sql.ast.AddColumnClause;
import com.starrocks.sql.ast.AlterClause;
import com.starrocks.sql.ast.AlterTableOperationClause;
import com.starrocks.sql.ast.AlterTableStmt;
import com.starrocks.sql.ast.BranchOptions;
import com.starrocks.sql.ast.ColumnDef;
import com.starrocks.sql.ast.CreateOrReplaceBranchClause;
import com.starrocks.sql.ast.CreateOrReplaceTagClause;
import com.starrocks.sql.ast.DropBranchClause;
import com.starrocks.sql.ast.DropTableStmt;
import com.starrocks.sql.ast.QualifiedName;
import com.starrocks.sql.ast.TableRef;
import com.starrocks.sql.ast.TableRenameClause;
import com.starrocks.sql.ast.TagOptions;
import com.starrocks.sql.ast.TruncateTableStmt;
import com.starrocks.sql.ast.expression.BinaryType;
import com.starrocks.sql.ast.expression.TypeDef;
import com.starrocks.sql.optimizer.operator.scalar.BinaryPredicateOperator;
import com.starrocks.sql.optimizer.operator.scalar.ColumnRefOperator;
import com.starrocks.sql.optimizer.operator.scalar.ConstantOperator;
import com.starrocks.sql.parser.NodePosition;
import com.starrocks.statistic.StatisticUtils;
import com.starrocks.system.Frontend;
import com.starrocks.type.IntegerType;
import com.starrocks.utframe.UtFrameUtils;
import mockit.Mock;
import mockit.MockUp;
import org.apache.iceberg.Table;
import org.apache.iceberg.aws.s3.S3FileIOProperties;
import org.apache.iceberg.inmemory.InMemoryFileIO;
import org.apache.iceberg.io.FileIO;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.mockito.Mockito;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;

// A table whose own FileIO asks for SSE-C is read-only, also in a catalog without any SSE-C setting.
public class IcebergSseCTableGuardTest extends TableTestBase {
    private static final String CATALOG_NAME = "iceberg_catalog";
    private static final String DB_NAME = "iceberg_db";
    private static final String TABLE_NAME = "iceberg_table";

    private static ConnectContext connectContext;

    private final IcebergCatalog icebergCatalog = Mockito.mock(IcebergCatalog.class);

    @BeforeAll
    public static void beforeClass() throws Exception {
        connectContext = UtFrameUtils.createDefaultCtx();
    }

    @BeforeEach
    public void mockCommitSideEffects() {
        mockedNativeTableB.newFastAppend().appendFile(FILE_B_1).appendFile(FILE_B_2).commit();
        new MockUp<GlobalStateMgr>() {
            @Mock
            public Future<?> refreshOthersFeTableAsync(TableName table, List<String> partitions) {
                return CompletableFuture.completedFuture(null);
            }
        };
        new MockUp<StatisticUtils>() {
            @Mock
            public void dropStatisticsAfterDropTable(com.starrocks.catalog.Table table) {
            }
        };
        new MockUp<NodeMgr>() {
            @Mock
            public Frontend getMySelf() {
                return new Frontend(FrontendNodeType.LEADER, "test-fe", "127.0.0.1", 9010);
            }
        };
        new MockUp<Frontend>() {
            @Mock
            public String getFeVersion() {
                return "test-version";
            }
        };
    }

    @Test
    public void testAlterTableRejected() {
        Table table = sseCTable();
        IcebergMetadata metadata = metadata(table);

        for (AlterClause clause : List.of(addColumn(), new TableRenameClause("renamed"),
                new CreateOrReplaceBranchClause(NodePosition.ZERO, "branch_1",
                        new BranchOptions(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty()),
                        true, false, false),
                new CreateOrReplaceTagClause(NodePosition.ZERO, "tag_1",
                        new TagOptions(Optional.empty(), Optional.empty()), true, false, false),
                new DropBranchClause(NodePosition.ZERO, "branch_1", true),
                new AlterTableOperationClause(NodePosition.ZERO, "expire_snapshots", List.of(), null))) {
            assertRejected("ALTER TABLE", () -> metadata.alterTable(connectContext, alterStmt(clause)));
        }
        Mockito.verify(table, Mockito.never()).newTransaction();
        Mockito.verify(icebergCatalog, Mockito.never()).renameTable(any(), any(), any(), any());
    }

    @Test
    public void testAlterTableOfPlainTable() throws Exception {
        IcebergMetadata metadata = metadata(mockedNativeTableB);

        metadata.alterTable(connectContext, alterStmt(addColumn()));
        metadata.alterTable(connectContext, alterStmt(new TableRenameClause("renamed")));

        mockedNativeTableB.refresh();
        Assertions.assertNotNull(mockedNativeTableB.schema().findField("added"));
        Mockito.verify(icebergCatalog).renameTable(any(), eq(DB_NAME), eq(TABLE_NAME), eq("renamed"));
    }

    @Test
    public void testTruncateTable() {
        Table table = sseCTable();
        long snapshotId = mockedNativeTableB.currentSnapshot().snapshotId();

        assertRejected("TRUNCATE TABLE", () -> metadata(table).truncateTable(truncateStmt(), connectContext));
        Mockito.verify(table, Mockito.never()).newDelete();
        mockedNativeTableB.refresh();
        Assertions.assertEquals(snapshotId, mockedNativeTableB.currentSnapshot().snapshotId());

        metadata(mockedNativeTableB).truncateTable(truncateStmt(), connectContext);
        mockedNativeTableB.refresh();
        Assertions.assertNotEquals(snapshotId, mockedNativeTableB.currentSnapshot().snapshotId());
    }

    @Test
    public void testMetadataDelete() {
        Table table = sseCTable();
        long snapshotId = mockedNativeTableB.currentSnapshot().snapshotId();

        assertRejected("DELETE", () -> metadata(table).executeMetadataDelete(
                icebergTable(table), k2Equals2(), connectContext));
        Mockito.verify(table, Mockito.never()).newDelete();
        mockedNativeTableB.refresh();
        Assertions.assertEquals(snapshotId, mockedNativeTableB.currentSnapshot().snapshotId());

        metadata(mockedNativeTableB).executeMetadataDelete(
                icebergTable(mockedNativeTableB), k2Equals2(), connectContext);
        mockedNativeTableB.refresh();
        Assertions.assertNotEquals(snapshotId, mockedNativeTableB.currentSnapshot().snapshotId());
    }

    @Test
    public void testDropTable() {
        for (boolean force : new boolean[] {false, true}) {
            assertRejected("DROP TABLE", () -> metadata(sseCTable()).dropTable(connectContext, dropStmt(force)));
        }
        Mockito.verify(icebergCatalog, Mockito.never()).dropTable(any(), any(), any(), anyBoolean());

        metadata(mockedNativeTableB).dropTable(connectContext, dropStmt(false));
        Mockito.verify(icebergCatalog).dropTable(connectContext, DB_NAME, TABLE_NAME, false);
    }

    // CREATE TABLE AS SELECT creates the table, fails at the sink and drops the table again.
    @Test
    public void testDropTableCreatedByCtas() {
        connectContext.setCTAS(true);
        try {
            metadata(sseCTable()).dropTable(connectContext, dropStmt(true));
            Mockito.verify(icebergCatalog).dropTable(connectContext, DB_NAME, TABLE_NAME, true);
        } finally {
            connectContext.setCTAS(false);
        }
        assertRejected("DROP TABLE", () -> metadata(sseCTable()).dropTable(connectContext, dropStmt(true)));
        Mockito.verify(icebergCatalog).dropTable(any(), any(), any(), anyBoolean());
    }

    // FileIO.properties() is optional; a FileIO without it has no SSE-C settings.
    @Test
    public void testFileIoWithoutProperties() throws Exception {
        Table table = tableWith(new InMemoryFileIO());
        Assertions.assertThrows(UnsupportedOperationException.class, () -> table.io().properties());
        IcebergMetadata metadata = metadata(table);

        metadata.alterTable(connectContext, alterStmt(addColumn()));
        long snapshotId = mockedNativeTableB.currentSnapshot().snapshotId();
        metadata.executeMetadataDelete(icebergTable(table), k2Equals2(), connectContext);
        metadata.truncateTable(truncateStmt(), connectContext);
        metadata.dropTable(connectContext, dropStmt(false));

        mockedNativeTableB.refresh();
        Assertions.assertNotNull(mockedNativeTableB.schema().findField("added"));
        Assertions.assertNotEquals(snapshotId, mockedNativeTableB.currentSnapshot().snapshotId());
        Mockito.verify(icebergCatalog).dropTable(connectContext, DB_NAME, TABLE_NAME, false);

        Map<String, String> config = new HashMap<>(IcebergMetadataTest.DEFAULT_CONFIG);
        config.put("aws.s3.sse.type", "sse-c");
        IcebergMetadata sseCCatalog = metadata(table, new IcebergCatalogProperties(config));
        assertRejected("ALTER TABLE", () -> sseCCatalog.alterTable(connectContext, alterStmt(addColumn())));
        assertRejected("TRUNCATE TABLE", () -> sseCCatalog.truncateTable(truncateStmt(), connectContext));
        assertRejected("DROP TABLE", () -> sseCCatalog.dropTable(connectContext, dropStmt(false)));
    }

    @Test
    public void testFileIoPropertiesFailurePropagates() {
        FileIO fileIO = Mockito.mock(FileIO.class);
        Mockito.when(fileIO.properties()).thenThrow(new IllegalStateException("closed"));
        Table table = tableWith(fileIO);

        Assertions.assertThrows(IllegalStateException.class,
                () -> metadata(table).truncateTable(truncateStmt(), connectContext));
        Mockito.verify(table, Mockito.never()).newDelete();
    }

    private Table sseCTable() {
        FileIO fileIO = Mockito.mock(FileIO.class);
        Mockito.when(fileIO.properties()).thenReturn(
                Map.of(S3FileIOProperties.SSE_TYPE, S3FileIOProperties.SSE_TYPE_CUSTOM));
        return tableWith(fileIO);
    }

    private Table tableWith(FileIO fileIO) {
        Table table = Mockito.spy(mockedNativeTableB);
        Mockito.doReturn(fileIO).when(table).io();
        return table;
    }

    private IcebergMetadata metadata(Table table) {
        return metadata(table, IcebergMetadataTest.DEFAULT_CATALOG_PROPERTIES);
    }

    private IcebergMetadata metadata(Table table, IcebergCatalogProperties catalogProperties) {
        Mockito.when(icebergCatalog.getTable(any(), eq(DB_NAME), eq(TABLE_NAME))).thenReturn(table);
        Mockito.when(icebergCatalog.getDB(any(), eq(DB_NAME))).thenReturn(new Database(1, DB_NAME));
        Mockito.when(icebergCatalog.getIcebergCatalogType()).thenReturn(IcebergCatalogType.HIVE_CATALOG);
        return new IcebergMetadata(CATALOG_NAME, IcebergMetadataTest.HDFS_ENVIRONMENT, icebergCatalog,
                Executors.newSingleThreadExecutor(), catalogProperties);
    }

    private static void assertRejected(String operation, Executable statement) {
        StarRocksConnectorException e = Assertions.assertThrows(StarRocksConnectorException.class, statement);
        Assertions.assertEquals(
                operation + " is not supported on SSE-C encrypted Iceberg tables; SSE-C applies to reads only.",
                e.getMessage());
    }

    private static AlterClause addColumn() {
        return new AddColumnClause(
                new ColumnDef("added", new TypeDef(IntegerType.INT), true), null, null, new HashMap<>());
    }

    private static AlterTableStmt alterStmt(AlterClause clause) {
        return new AlterTableStmt(tableRef(), Lists.newArrayList(clause));
    }

    private static TruncateTableStmt truncateStmt() {
        return new TruncateTableStmt(tableRef());
    }

    private static DropTableStmt dropStmt(boolean force) {
        return new DropTableStmt(false, tableRef(), force);
    }

    private static TableRef tableRef() {
        return new TableRef(QualifiedName.of(Lists.newArrayList(CATALOG_NAME, DB_NAME, TABLE_NAME)), null,
                NodePosition.ZERO);
    }

    private static IcebergTable icebergTable(Table nativeTable) {
        return new IcebergTable(1, TABLE_NAME, CATALOG_NAME, CATALOG_NAME, DB_NAME, TABLE_NAME, "",
                Lists.newArrayList(), nativeTable, Maps.newHashMap());
    }

    private static BinaryPredicateOperator k2Equals2() {
        return new BinaryPredicateOperator(BinaryType.EQ,
                new ColumnRefOperator(1, IntegerType.INT, "k2", true), ConstantOperator.createInt(2));
    }
}
