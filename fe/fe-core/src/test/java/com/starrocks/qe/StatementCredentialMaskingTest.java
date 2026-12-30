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

import com.google.common.base.Throwables;
import com.starrocks.common.ExceptionChecker;
import com.starrocks.common.util.CredentialMask;
import com.starrocks.connector.parser.trino.TrinoParserUtils;
import com.starrocks.http.HttpConnectContext;
import com.starrocks.http.HttpResultSender;
import com.starrocks.mysql.MysqlChannel;
import com.starrocks.mysql.MysqlCommand;
import com.starrocks.qe.scheduler.Coordinator;
import com.starrocks.server.GlobalStateMgr;
import com.starrocks.sql.ast.StatementBase;
import com.starrocks.sql.common.StarRocksPlannerException;
import com.starrocks.sql.common.UnsupportedException;
import com.starrocks.sql.parser.AstBuilder;
import com.starrocks.sql.parser.ParsingException;
import com.starrocks.sql.parser.SqlParser;
import com.starrocks.sql.plan.ExecPlan;
import com.starrocks.thrift.TResultBatch;
import io.netty.channel.ChannelHandlerContext;
import mockit.Expectations;
import mockit.Mock;
import mockit.MockUp;
import mockit.Mocked;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.xnio.StreamConnection;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

// The text of a running statement is shown and logged with its credentials masked.
public class StatementCredentialMaskingTest {
    public static final String KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    public static final String FILES_QUERY = "SELECT * FROM FILES(\"path\" = \"s3://bucket/a.parquet\", "
            + "\"format\" = \"parquet\", \"aws.s3.sse.type\" = \"sse-c\", \"aws.s3.sse.customer_key\" = \"" + KEY + "\")";
    public static final String MASKED_FILES_QUERY = FILES_QUERY.replace("\"" + KEY + "\"", CredentialMask.SHORT);
    public static final String PLAIN_QUERY = "SELECT * FROM t0";
    private static final String ALTER_CATALOG =
            "ALTER CATALOG my_catalog SET (\"aws.s3.sse.customer_key\" = \"" + KEY + "\")";

    @Mocked
    private MysqlChannel channel;
    @Mocked
    private StreamConnection connection;
    @Mocked
    private GlobalStateMgr globalStateMgr;

    @BeforeEach
    public void setUp() {
        VariableMgr variableMgr = new VariableMgr();
        new Expectations() {
            {
                channel.getRemoteHostPortString();
                minTimes = 0;
                result = "127.0.0.1:12345";

                globalStateMgr.getVariableMgr();
                minTimes = 0;
                result = variableMgr;

                globalStateMgr.getSqlParser();
                minTimes = 0;
                result = new SqlParser(AstBuilder.getInstance());
            }
        };
    }

    @AfterEach
    public void tearDown() {
        ConnectContext.remove();
    }

    private ConnectContext contextRunning(MysqlCommand command, String sql) {
        ConnectContext ctx = new ConnectContext(connection);
        ctx.setCommand(command);
        ctx.setStartTime();
        ctx.setQualifiedUser("test_user");
        ctx.setThreadLocalInfo();
        ctx.setExecutor(new StmtExecutor(ctx, SqlParser.parse(sql, ctx.getSessionVariable()).get(0)));
        return ctx;
    }

    // A CREATE USER statement whose password starts at the given position. The redactor does not recognise a
    // password without its closing quote, so a statement cut inside it must be masked before it is cut.
    private static String createUserWithPasswordAt(int position) {
        String head = "CREATE USER u";
        String clause = "IDENTIFIED BY '";
        return head + " ".repeat(position - head.length() - clause.length()) + clause + KEY + "'";
    }

    // Each statement with the text that is expected to be shown for it.
    public static Stream<Arguments> shownStatements() {
        return Stream.of(Arguments.of(FILES_QUERY, MASKED_FILES_QUERY), Arguments.of(PLAIN_QUERY, PLAIN_QUERY));
    }

    // Returns the messages logged, down to DEBUG, to the loggers of the given classes while running body.
    public static List<String> captureLogs(ExceptionChecker.ThrowingRunnable body, Class<?>... loggerClasses)
            throws Throwable {
        List<String> messages = new CopyOnWriteArrayList<>();
        captureLogs(messages, body, loggerClasses);
        return messages;
    }

    // The same, adding each message to messages as soon as it is logged, so that body can wait for one.
    public static void captureLogs(List<String> messages, ExceptionChecker.ThrowingRunnable body,
                                   Class<?>... loggerClasses) throws Throwable {
        captureEvents(event -> messages.add(event.getMessage().getFormattedMessage()), body, loggerClasses);
    }

    // The messages together with the stack traces of their exceptions, as the appenders print them.
    public static String captureLogsWithTraces(ExceptionChecker.ThrowingRunnable body, Class<?>... loggerClasses)
            throws Throwable {
        StringBuffer logs = new StringBuffer();
        captureEvents(event -> {
            logs.append(event.getMessage().getFormattedMessage()).append('\n');
            if (event.getThrown() != null) {
                logs.append(Throwables.getStackTraceAsString(event.getThrown()));
            }
        }, body, loggerClasses);
        return logs.toString();
    }

    private static void captureEvents(Consumer<LogEvent> consumer, ExceptionChecker.ThrowingRunnable body,
                                      Class<?>... loggerClasses) throws Throwable {
        AbstractAppender collector = new AbstractAppender(
                "statement-credential-masking-test", null, null, true, Property.EMPTY_ARRAY) {
            @Override
            public void append(LogEvent event) {
                consumer.accept(event);
            }
        };
        List<Logger> loggers = Arrays.stream(loggerClasses)
                .map(clazz -> (Logger) LogManager.getLogger(clazz))
                .collect(Collectors.toList());
        List<Level> levels = loggers.stream().map(Logger::getLevel).collect(Collectors.toList());
        collector.start();
        try {
            // Add every appender before setting the levels: adding the first appender to a logger reconfigures the
            // loggers, which resets a level set before it.
            loggers.forEach(logger -> logger.addAppender(collector));
            loggers.forEach(logger -> logger.setLevel(Level.DEBUG));
            body.run();
        } finally {
            for (int i = 0; i < loggers.size(); i++) {
                loggers.get(i).setLevel(levels.get(i));
                loggers.get(i).removeAppender(collector);
            }
            collector.stop();
        }
    }

    // Returns the warning logged when the connection is checked after the given timeout has passed.
    private static String timeoutWarning(ConnectContext ctx, long timeoutSeconds) throws Throwable {
        List<String> messages = captureLogs(() -> ctx.checkTimeout(ctx.getStartTime() + timeoutSeconds * 1000 + 1),
                ConnectContext.class);
        return messages.stream().filter(m -> m.startsWith("kill ") && m.contains("timeout")).findFirst()
                .orElseThrow(() -> new AssertionError(messages.toString()));
    }

    private static void assertNoKey(String text) {
        assertFalse(text.contains(KEY.substring(0, 8)), text);
    }

    private static void assertMasked(String text) {
        assertNoKey(text);
        assertTrue(text.contains("my_catalog"), text);
        assertTrue(text.contains(CredentialMask.SHORT), text);
    }

    @Test
    public void testWaitTimeoutWarningIsMasked() throws Throwable {
        ConnectContext ctx = contextRunning(MysqlCommand.COM_SLEEP, ALTER_CATALOG);
        assertMasked(timeoutWarning(ctx, ctx.getSessionVariable().getWaitTimeoutS()));
    }

    @Test
    public void testExecutionTimeoutWarningIsMasked() throws Throwable {
        ConnectContext ctx = contextRunning(MysqlCommand.COM_QUERY, ALTER_CATALOG);
        assertMasked(timeoutWarning(ctx, ctx.getExecTimeout()));
    }

    @Test
    public void testProcesslistRowIsMasked() {
        ConnectContext ctx = contextRunning(MysqlCommand.COM_QUERY, ALTER_CATALOG);
        assertMasked(ctx.toThreadInfo().toRow(System.currentTimeMillis(), false).get(8));
        assertMasked(ctx.toThreadInfo().toRow(System.currentTimeMillis(), true).get(8));
    }

    @Test
    public void testProcesslistRowIsMaskedBeforeItIsCut() {
        ConnectContext ctx = contextRunning(MysqlCommand.COM_QUERY, createUserWithPasswordAt(90));
        String info = ctx.toThreadInfo().toRow(System.currentTimeMillis(), false).get(8);
        assertNoKey(info);
        assertTrue(info.contains("IDENTIFIED BY '" + CredentialMask.SHORT + "'"), info);
    }

    @Test
    public void testWaitTimeoutWarningIsMaskedBeforeItIsCut() throws Throwable {
        ConnectContext ctx = contextRunning(MysqlCommand.COM_SLEEP, createUserWithPasswordAt(118));
        String warning = timeoutWarning(ctx, ctx.getSessionVariable().getWaitTimeoutS());
        assertNoKey(warning);
        assertTrue(warning.contains("IDENTIFIED BY '" + CredentialMask.SHORT + "'"), warning);
    }

    @Test
    public void testTimeoutWarningIsMaskedBeforeItIsCut() throws Throwable {
        ConnectContext ctx = contextRunning(MysqlCommand.COM_QUERY, createUserWithPasswordAt(118));
        String warning = timeoutWarning(ctx, ctx.getExecTimeout());
        assertNoKey(warning);
        assertTrue(warning.contains("IDENTIFIED BY '" + CredentialMask.SHORT + "'"), warning);
    }

    @Test
    public void testShutdownWarningIsMasked() throws Throwable {
        new Expectations() {
            {
                globalStateMgr.getAuthenticationMgr().getMaxConn(anyString);
                result = 1L;
            }
        };
        ConnectContext ctx = contextRunning(MysqlCommand.COM_QUERY, ALTER_CATALOG);
        ConnectScheduler scheduler = new ConnectScheduler(1);
        assertTrue(scheduler.registerConnection(ctx).first);
        try {
            List<String> messages = captureLogs(scheduler::printAllRunningQuery, ConnectScheduler.class);
            assertMasked(messages.stream().filter(m -> m.startsWith("FE ShutDown! Running Query:")).findFirst()
                    .orElseThrow(() -> new AssertionError(messages.toString())));
        } finally {
            scheduler.unregisterConnection(ctx);
        }
    }

    @Test
    public void testStatementWithoutCredentialsIsUnchanged() {
        String sql = "SELECT " + "1234567890 + ".repeat(20) + "1";
        ConnectContext ctx = contextRunning(MysqlCommand.COM_QUERY, sql);
        assertEquals(sql, ctx.toThreadInfo().toRow(System.currentTimeMillis(), true).get(8));
        assertEquals(sql.substring(0, 100), ctx.toThreadInfo().toRow(System.currentTimeMillis(), false).get(8));
    }

    @Test
    public void testNothingIsLoggedBeforeTheTimeout() throws Throwable {
        for (MysqlCommand command : List.of(MysqlCommand.COM_SLEEP, MysqlCommand.COM_QUERY)) {
            ConnectContext ctx = contextRunning(command, ALTER_CATALOG);
            assertEquals(List.of(),
                    captureLogs(() -> assertFalse(ctx.checkTimeout(ctx.getStartTime())), ConnectContext.class));
        }
    }

    @ParameterizedTest
    @MethodSource("shownStatements")
    public void testHttpResultWarningIsMasked(String sql, String shown) throws Throwable {
        ChannelHandlerContext nettyChannel = mock(ChannelHandlerContext.class, RETURNS_DEEP_STUBS);
        HttpConnectContext context = mock(HttpConnectContext.class);
        when(context.getNettyChannel()).thenReturn(nettyChannel);
        when(context.getQueryId()).thenReturn(UUID.randomUUID());
        when(context.isOnlyOutputResultRaw()).thenReturn(true);
        TResultBatch resultBatch = new TResultBatch();
        resultBatch.setRows(List.of(ByteBuffer.allocate(1)));
        RowBatch rowBatch = new RowBatch();
        rowBatch.setBatch(resultBatch);
        rowBatch.setEos(true);
        Coordinator coord = mock(Coordinator.class);
        when(coord.getNext()).thenReturn(rowBatch);
        ExecPlan execPlan = mock(ExecPlan.class);

        // The mocked channel is neither writable nor active, so the query is cancelled with a warning.
        List<String> messages = captureLogs(() -> new HttpResultSender(context).sendQueryResult(coord, execPlan, sql),
                HttpResultSender.class);
        assertEquals(List.of("http query:channel is closed, cancel query, query id:null, query:" + shown), messages);
    }

    private static SessionVariable trinoDialect() {
        SessionVariable sessionVariable = new SessionVariable();
        sessionVariable.setSqlDialect("trino");
        sessionVariable.setEnableDialectDowngrade(true);
        return sessionVariable;
    }

    private static void mockTrinoParserToThrow(Throwable failure) {
        new MockUp<TrinoParserUtils>() {
            @Mock
            public StatementBase toStatement(String query, long sqlMode) throws Throwable {
                throw failure;
            }
        };
    }

    @Test
    public void testParserOutOfMemoryWarningHasNoStatement() throws Throwable {
        OutOfMemoryError failure = new OutOfMemoryError("mock");
        mockTrinoParserToThrow(failure);
        List<String> messages = captureLogs(() -> assertSame(failure,
                assertThrows(OutOfMemoryError.class, () -> SqlParser.parse(FILES_QUERY, trinoDialect()))), SqlParser.class);
        assertEquals(List.of("parser out of memory"), messages);
    }

    @ParameterizedTest
    @MethodSource("shownStatements")
    public void testTrinoParseFailureWarningsAreMasked(String sql, String shown) throws Throwable {
        for (RuntimeException failure : List.of(new ParsingException("mock"),
                new io.trino.sql.parser.ParsingException("mock"))) {
            mockTrinoParserToThrow(failure);
            List<StatementBase> statements = new ArrayList<>();
            List<String> messages = captureLogs(() -> statements.addAll(SqlParser.parse(sql, trinoDialect())),
                    SqlParser.class);
            assertTrue(messages.stream().anyMatch(m -> m.startsWith("Trino parse sql [" + shown + "] error")),
                    messages.toString());
            // The statement that is executed keeps its text.
            assertEquals(sql, statements.get(0).getOrigStmt().originStmt);
        }
    }

    @ParameterizedTest
    @MethodSource("shownStatements")
    public void testUnsupportedStatementWarningIsMasked(String sql, String shown) throws Throwable {
        new MockUp<TrinoParserUtils>() {
            @Mock
            public StatementBase toStatement(String query, long sqlMode) {
                throw UnsupportedException.unsupportedException("mock");
            }
        };
        List<String> messages = captureLogs(
                () -> assertThrows(UnsupportedException.class, () -> SqlParser.parse(sql, trinoDialect())),
                SqlParser.class);
        assertTrue(messages.stream().anyMatch(m -> m.startsWith("Sql [" + shown + "] are not supported")),
                messages.toString());
    }

    @ParameterizedTest
    @MethodSource("shownStatements")
    public void testFallbackParseFailureWarningIsMasked(String sql, String shown) throws Throwable {
        mockTrinoParserToThrow(new ParsingException("mock"));
        // Neither dialect parses a statement that ends with WHERE.
        List<String> messages = captureLogs(
                () -> assertThrows(StarRocksPlannerException.class,
                        () -> SqlParser.parse(sql + " WHERE", trinoDialect())),
                SqlParser.class);
        assertTrue(messages.stream().anyMatch(m -> m.startsWith("StarRocks parse sql [" + shown + " WHERE] error")),
                messages.toString());
        assertTrue(messages.stream().noneMatch(m -> m.contains(KEY.substring(0, 8))), messages.toString());
    }

    // A parser error quotes the wrong token on its own, so it is not logged next to a masked statement.
    @ParameterizedTest
    @MethodSource("shownStatements")
    public void testParserErrorIsNotLoggedNextToMaskedStatement(String sql, String shown) throws Throwable {
        for (RuntimeException failure : List.of(new ParsingException("bad " + KEY),
                new io.trino.sql.parser.ParsingException("bad " + KEY),
                assertThrows(UnsupportedException.class,
                        () -> UnsupportedException.unsupportedException("bad " + KEY)))) {
            mockTrinoParserToThrow(failure);
            String logs = captureLogsWithTraces(() -> {
                try {
                    SqlParser.parse(sql, trinoDialect());
                } catch (UnsupportedException e) {
                    assertSame(failure, e);
                }
            }, SqlParser.class);
            assertEquals(sql.equals(shown), logs.contains("bad " + KEY), logs);
        }
    }

    @ParameterizedTest
    @MethodSource("shownStatements")
    public void testFallbackParserErrorIsNotLoggedNextToMaskedStatement(String sql, String shown) throws Throwable {
        mockTrinoParserToThrow(new ParsingException("mock"));
        // The parser error quotes the string that follows the statement.
        String logs = captureLogsWithTraces(() -> assertThrows(StarRocksPlannerException.class,
                () -> SqlParser.parse(sql + " LIMIT 'unexpected'", trinoDialect())), SqlParser.class);
        assertEquals(sql.equals(shown), logs.contains("at line 1, column"), logs);
    }
}
