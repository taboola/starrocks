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

package com.starrocks.qe;

import com.starrocks.common.Config;
import com.starrocks.common.ExceptionChecker;
import com.starrocks.common.FeConstants;
import com.starrocks.common.InternalErrorCode;
import com.starrocks.common.QueryPlanLog;
import com.starrocks.common.StarRocksException;
import com.starrocks.common.util.UUIDUtil;
import com.starrocks.connector.exception.RemoteFileNotFoundException;
import com.starrocks.planner.RangeColocateUnalignedException;
import com.starrocks.rpc.RpcException;
import com.starrocks.sql.StatementPlanner;
import com.starrocks.sql.ast.OriginStatement;
import com.starrocks.sql.ast.StatementBase;
import com.starrocks.sql.parser.SqlParser;
import com.starrocks.sql.plan.ConnectorPlanTestBase;
import com.starrocks.sql.plan.ExecPlan;
import com.starrocks.sql.plan.PlanTestBase;
import mockit.Mock;
import mockit.MockUp;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.ArrayList;
import java.util.List;

import static com.starrocks.qe.StatementCredentialMaskingTest.captureLogs;
import static com.starrocks.qe.StatementCredentialMaskingTest.captureLogsWithTraces;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

public class ExecuteExceptionHandlerTest extends PlanTestBase {

    @Test
    public void testHandleRemoteFileNotFoundException_1() throws Exception {
        String sql = "select * from t0";
        StatementBase statementBase = SqlParser.parse(sql, connectContext.getSessionVariable()).get(0);
        ExecPlan execPlan = getExecPlan(sql);
        ExecuteExceptionHandler.RetryContext retryContext =
                new ExecuteExceptionHandler.RetryContext(0, execPlan, connectContext, statementBase);
        Assertions.assertThrows(RemoteFileNotFoundException.class,
                () -> ExecuteExceptionHandler.handle(new RemoteFileNotFoundException("mock"), retryContext));
    }


    @Test
    public void testHandleRemoteFileNotFoundException_2() throws Exception {
        ConnectorPlanTestBase.mockHiveCatalog(connectContext);
        String sql = "select * from hive0.tpch.customer_view";
        StatementBase statementBase = SqlParser.parse(sql, connectContext.getSessionVariable()).get(0);
        ExecPlan execPlan = getExecPlan(sql);
        ExecuteExceptionHandler.RetryContext retryContext =
                new ExecuteExceptionHandler.RetryContext(0, execPlan, connectContext, statementBase);
        try {
            ExecuteExceptionHandler.handle(new RemoteFileNotFoundException("mock"), retryContext);
        } catch (Exception e) {
            fail("should not throw any exception");
        }
    }

    @Test
    public void testHandleRpcException() throws Exception {
        String sql = "select * from t0";
        StatementBase statementBase = SqlParser.parse(sql, connectContext.getSessionVariable()).get(0);
        ExecPlan execPlan = getExecPlan(sql);
        ExecuteExceptionHandler.RetryContext retryContext =
                new ExecuteExceptionHandler.RetryContext(0, execPlan, connectContext, statementBase);
        ExceptionChecker.expectThrowsNoException(() ->
                ExecuteExceptionHandler.handle(new RpcException("mock"), retryContext));
        // execPlan is built
        Assertions.assertNotEquals(retryContext.getExecPlan(), execPlan);
    }

    @Test
    public void testHandleUseException_1() throws Exception {
        String sql = "select * from t0";
        StatementBase statementBase = SqlParser.parse(sql, connectContext.getSessionVariable()).get(0);
        ExecPlan execPlan = getExecPlan(sql);
        ExecuteExceptionHandler.RetryContext retryContext =
                new ExecuteExceptionHandler.RetryContext(0, execPlan, connectContext, statementBase);
        try {
            ExecuteExceptionHandler.handle(new StarRocksException("invalid field name"), retryContext);
            Assertions.assertTrue(retryContext.getExecPlan() != execPlan);
        } catch (Exception e) {
            fail("should not throw any exception");
        }
    }

    @Test
    public void testHandleUseException_2() throws Exception {
        String sql = "select * from t0";
        StatementBase statementBase = SqlParser.parse(sql, connectContext.getSessionVariable()).get(0);
        ExecPlan execPlan = getExecPlan(sql);
        ExecuteExceptionHandler.RetryContext retryContext =
                new ExecuteExceptionHandler.RetryContext(0, execPlan, connectContext, statementBase);
        Assertions.assertThrows(StarRocksException.class,
                () -> ExecuteExceptionHandler.handle(new StarRocksException("other exception"), retryContext));
    }

    @Test
    public void testHandleUseException_3() throws Exception {
        // cancel with backend not alive, should retry
        String sql = "select * from t1";
        StatementBase statementBase = SqlParser.parse(sql, connectContext.getSessionVariable()).get(0);
        ExecPlan execPlan = getExecPlan(sql);
        ExecuteExceptionHandler.RetryContext retryContext =
                new ExecuteExceptionHandler.RetryContext(0, execPlan, connectContext, statementBase);
        Assertions.assertEquals(retryContext.getExecPlan(), execPlan);

        ExceptionChecker.expectThrowsNoException(() -> ExecuteExceptionHandler.handle(new StarRocksException(
                InternalErrorCode.CANCEL_NODE_NOT_ALIVE_ERR, FeConstants.BACKEND_NODE_NOT_FOUND_ERROR), retryContext));

        Assertions.assertNotEquals(retryContext.getExecPlan(), execPlan);
    }

    @Test
    public void testHandleRangeColocateUnalignedException() throws Exception {
        String sql = "select * from t0";
        StatementBase statementBase = SqlParser.parse(sql, connectContext.getSessionVariable()).get(0);
        ExecPlan execPlan = getExecPlan(sql);
        ExecuteExceptionHandler.RetryContext retryContext =
                new ExecuteExceptionHandler.RetryContext(0, execPlan, connectContext, statementBase);

        // The plan's tablet -> bucket assignment is stale; only a new plan can dispatch the query.
        ExceptionChecker.expectThrowsNoException(() -> ExecuteExceptionHandler.handle(
                new RangeColocateUnalignedException("range colocate group 1 has a stale bucket assignment in "
                        + "physical partition 2"), retryContext));

        Assertions.assertNotEquals(execPlan, retryContext.getExecPlan());
    }

    @Test
    public void testOtherIllegalStateExceptionIsNotRetried() throws Exception {
        String sql = "select * from t0";
        StatementBase statementBase = SqlParser.parse(sql, connectContext.getSessionVariable()).get(0);
        ExecPlan execPlan = getExecPlan(sql);
        ExecuteExceptionHandler.RetryContext retryContext =
                new ExecuteExceptionHandler.RetryContext(0, execPlan, connectContext, statementBase);

        Assertions.assertThrows(IllegalStateException.class, () -> ExecuteExceptionHandler.handle(
                new IllegalStateException("unrelated"), retryContext));
        Assertions.assertEquals(execPlan, retryContext.getExecPlan());
    }

    @ParameterizedTest
    @MethodSource("com.starrocks.qe.StatementCredentialMaskingTest#shownStatements")
    public void testRetryLogsMaskTheStatement(String sql, String shown) throws Throwable {
        StatementBase statement = SqlParser.parse(sql, connectContext.getSessionVariable()).get(0);
        new MockUp<StatementPlanner>() {
            @Mock
            public ExecPlan plan(StatementBase stmt, ConnectContext session) {
                throw new IllegalStateException("mock");
            }
        };
        ExecuteExceptionHandler.RetryContext retryContext =
                new ExecuteExceptionHandler.RetryContext(0, null, connectContext, statement);

        List<String> messages = captureLogs(() -> Assertions.assertThrows(RpcException.class,
                        () -> ExecuteExceptionHandler.handle(new RpcException("mock"), retryContext)),
                ExecuteExceptionHandler.class);

        for (String line : List.of("Query cancelled by crash of backends", "encounter exception when retry")) {
            assertTrue(messages.stream().anyMatch(m -> m.startsWith(line) && m.contains("[SQL=" + shown + "]")),
                    messages.toString());
        }
    }

    @ParameterizedTest
    @MethodSource("com.starrocks.qe.StatementCredentialMaskingTest#shownStatements")
    public void testErrorsAreNotLoggedNextToMaskedStatement(String sql, String shown) throws Throwable {
        StatementBase statement = SqlParser.parse(sql, connectContext.getSessionVariable()).get(0);
        new MockUp<StatementPlanner>() {
            @Mock
            public ExecPlan plan(StatementBase stmt, ConnectContext session) {
                throw new IllegalStateException("bad " + StatementCredentialMaskingTest.KEY);
            }
        };
        ExecuteExceptionHandler.RetryContext retryContext =
                new ExecuteExceptionHandler.RetryContext(0, null, connectContext, statement);

        String logs = captureLogsWithTraces(() -> Assertions.assertThrows(RpcException.class,
                        () -> ExecuteExceptionHandler.handle(
                                new RpcException("bad " + StatementCredentialMaskingTest.KEY), retryContext)),
                ExecuteExceptionHandler.class);

        Assertions.assertTrue(logs.contains("Query cancelled by crash of backends"), logs);
        Assertions.assertTrue(logs.contains("encounter exception when retry"), logs);
        Assertions.assertEquals(sql.equals(shown), logs.contains("bad " + StatementCredentialMaskingTest.KEY), logs);
    }

    @ParameterizedTest
    @MethodSource("com.starrocks.qe.StatementCredentialMaskingTest#shownStatements")
    public void testPlanLogHasNoErrorNextToMaskedStatement(String sql, String shown) throws Exception {
        List<String> plans = new ArrayList<>();
        new MockUp<QueryPlanLog>() {
            @Mock
            public void log(String message) {
                plans.add(message);
            }
        };
        String error = "bad " + StatementCredentialMaskingTest.KEY;
        connectContext.setQueryId(UUIDUtil.genUUID());
        boolean logPlan = Config.log_plan_on_query_failure;
        Config.log_plan_on_query_failure = true;
        try {
            ExecuteExceptionHandler.logFailedQueryPlan(getExecPlan("select * from t0"), connectContext,
                    new OriginStatement(sql), error, QueryState.ErrType.INTERNAL_ERR);
        } finally {
            Config.log_plan_on_query_failure = logPlan;
        }

        Assertions.assertEquals(1, plans.size());
        Assertions.assertTrue(plans.get(0).contains("error=" + (sql.equals(shown) ? error : "") + ", sql=" + shown),
                plans.get(0));
    }
}
