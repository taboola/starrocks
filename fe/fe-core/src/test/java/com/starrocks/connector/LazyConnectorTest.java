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

package com.starrocks.connector;

import com.starrocks.connector.exception.StarRocksConnectorException;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

public class LazyConnectorTest {

    @Test
    public void testBrokenCatalogDoesNotStopMemoryTracking() {
        Map<String, String> properties = Map.of(
                "iceberg.catalog.type", "hive",
                "iceberg.catalog.hive.metastore.uris", "thrift://127.0.0.1:9083");
        Map<String, String> brokenProperties = new HashMap<>(properties);
        brokenProperties.put("iceberg.catalog.s3.sse.type", "custom");
        ConnectorMgr connectorMgr = new ConnectorMgr();
        // A stored catalog is replayed without initializing its connector.
        connectorMgr.createConnector(new ConnectorContext("broken", "iceberg", brokenProperties), true);
        connectorMgr.createConnector(new ConnectorContext("good", "iceberg", properties), true);
        // An iceberg catalog is tracked only once its native catalog exists.
        connectorMgr.getConnector("good").getMetadata();

        Assertions.assertEquals(Set.of("IcebergConnector.good"), connectorMgr.getMemTrackers().keySet());
        // The broken catalog is tried again on every call.
        Assertions.assertEquals(Set.of("IcebergConnector.good"), connectorMgr.getMemTrackers().keySet());
        StarRocksConnectorException e = Assertions.assertThrows(StarRocksConnectorException.class,
                () -> connectorMgr.getConnector("broken").getMetadata());
        Assertions.assertTrue(
                e.getMessage().contains("set aws.s3.sse.type = sse-c and aws.s3.sse.customer_key instead"),
                e.getMessage());
    }
}
