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

import com.starrocks.qe.ConnectContext;
import com.starrocks.sql.plan.ExecPlan;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class QueryHistoryTest {
    @Test
    public void testOriginSqlIsMasked() {
        ConnectContext context = mock(ConnectContext.class, RETURNS_DEEP_STUBS);
        when(context.getExecutor().getOriginStmtInString())
                .thenReturn("SELECT * FROM FILES(\"aws.s3.secret_key\" = \"Zq7Xw9Kv3Jm5Ry1D\")");
        Assertions.assertEquals("SELECT * FROM FILES(\"aws.s3.secret_key\" = ***)",
                new QueryHistory(context, mock(ExecPlan.class, RETURNS_DEEP_STUBS)).getOriginSQL());
    }
}
