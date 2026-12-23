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
import com.starrocks.connector.CatalogConnector;
import com.starrocks.connector.ConnectorMgr;
import com.starrocks.connector.exception.StarRocksConnectorException;
import com.starrocks.credential.CloudConfiguration;
import com.starrocks.credential.CloudConfigurationFactory;
import com.starrocks.credential.CloudType;
import com.starrocks.server.GlobalStateMgr;
import mockit.Expectations;
import mockit.Mocked;
import org.apache.iceberg.Table;
import org.apache.iceberg.io.FileIO;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

// Writing to an SSE-C encrypted Iceberg table is not supported (BE output streams do not send the customer-key
// headers), so IcebergUtil.getVendedCloudConfigurationForWrite must reject it for every catalog type - including a
// catalog whose resolved configuration is CloudType.DEFAULT (no static AWS credentials), where the SSE-C request is
// visible only in the native table's FileIO properties, not in the typed configuration.
public class IcebergTableSinkTest {

    private static String sseCKey() {
        return Base64.getEncoder().encodeToString(
                "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));
    }

    @Test
    public void testSseCWriteRejectedForNonRestCatalogWithoutStaticCreds(@Mocked GlobalStateMgr globalStateMgr,
                                                                         @Mocked ConnectorMgr connectorMgr,
                                                                         @Mocked CatalogConnector connector,
                                                                         @Mocked IcebergTable icebergTable,
                                                                         @Mocked Table nativeTable,
                                                                         @Mocked FileIO fileIO) {
        String key = sseCKey();
        Map<String, String> catalogProps = new HashMap<>();
        catalogProps.put("iceberg.catalog.type", "hive");
        catalogProps.put("hive.metastore.uris", "thrift://127.0.0.1:9083");
        catalogProps.put("aws.s3.sse.type", "sse-c");
        catalogProps.put("aws.s3.sse.customer_key", key);
        // A Hive catalog with SSE-C but no static AWS credentials: the resolved configuration is DEFAULT, so the
        // typed config carries no SSE-C and the empty getCatalogProperties() of a non-REST catalog cannot reveal it.
        CloudConfiguration cc = CloudConfigurationFactory.buildCloudConfigurationForStorage(catalogProps);
        Assertions.assertEquals(CloudType.DEFAULT, cc.getCloudType());

        // What the Hive catalog's FileIO carries: the catalog properties plus the translated s3.sse.* keys
        // (IcebergConnector.withIcebergSseProperties), and no s3.access-key-id / s3.secret-access-key.
        Map<String, String> ioProps = new HashMap<>(catalogProps);
        ioProps.put("s3.sse.type", "custom");
        ioProps.put("s3.sse.key", key);

        new Expectations() {
            {
                icebergTable.getNativeTable();
                result = nativeTable;
                minTimes = 0;

                nativeTable.location();
                result = "s3://bucket/a";
                minTimes = 0;

                nativeTable.io();
                result = fileIO;
                minTimes = 0;

                fileIO.properties();
                result = ioProps;
                minTimes = 0;

                GlobalStateMgr.getCurrentState();
                result = globalStateMgr;
                minTimes = 0;

                globalStateMgr.getConnectorMgr();
                result = connectorMgr;
                minTimes = 0;

                connectorMgr.getConnector("hive_ice");
                result = connector;
                minTimes = 0;

                connector.getMetadata().getCloudConfiguration();
                result = cc;
                minTimes = 0;

                // IcebergCatalog.getCatalogProperties() default for every non-REST native catalog.
                connector.getMetadata().getCatalogProperties();
                result = new HashMap<String, String>();
                minTimes = 0;
            }
        };

        Assertions.assertThrows(StarRocksConnectorException.class,
                () -> IcebergUtil.getVendedCloudConfigurationForWrite("hive_ice", icebergTable));
    }

    @Test
    public void testSseCWriteRejectedForRestCatalogWithoutStaticCreds(@Mocked GlobalStateMgr globalStateMgr,
                                                                      @Mocked ConnectorMgr connectorMgr,
                                                                      @Mocked CatalogConnector connector,
                                                                      @Mocked IcebergTable icebergTable,
                                                                      @Mocked Table nativeTable,
                                                                      @Mocked FileIO fileIO) {
        String key = sseCKey();
        // A REST catalog that merges the SSE-C request into its config: both its FileIO properties and the
        // server-merged getCatalogProperties() carry the native s3.sse.* keys, with no static credentials.
        Map<String, String> ioProps = new HashMap<>();
        ioProps.put("s3.sse.type", "custom");
        ioProps.put("s3.sse.key", key);
        Map<String, String> restMerged = new HashMap<>(ioProps);

        new Expectations() {
            {
                icebergTable.getNativeTable();
                result = nativeTable;
                minTimes = 0;

                nativeTable.location();
                result = "s3://bucket/a";
                minTimes = 0;

                nativeTable.io();
                result = fileIO;
                minTimes = 0;

                fileIO.properties();
                result = ioProps;
                minTimes = 0;

                GlobalStateMgr.getCurrentState();
                result = globalStateMgr;
                minTimes = 0;

                globalStateMgr.getConnectorMgr();
                result = connectorMgr;
                minTimes = 0;

                connectorMgr.getConnector("rest_ice");
                result = connector;
                minTimes = 0;

                connector.getMetadata().getCloudConfiguration();
                result = CloudConfigurationFactory.buildCloudConfigurationForStorage(new HashMap<>());
                minTimes = 0;

                connector.getMetadata().getCatalogProperties();
                result = restMerged;
                minTimes = 0;
            }
        };

        Assertions.assertThrows(StarRocksConnectorException.class,
                () -> IcebergUtil.getVendedCloudConfigurationForWrite("rest_ice", icebergTable));
    }
}
