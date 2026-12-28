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

import com.starrocks.catalog.Catalog;
import com.starrocks.catalog.IcebergTable;
import com.starrocks.connector.CatalogConnector;
import com.starrocks.connector.ConnectorMetadata;
import com.starrocks.connector.ConnectorMgr;
import com.starrocks.connector.exception.StarRocksConnectorException;
import com.starrocks.connector.share.credential.AwsSseCUtil;
import com.starrocks.credential.CloudConfiguration;
import com.starrocks.credential.CloudConfigurationFactory;
import com.starrocks.credential.CloudType;
import com.starrocks.server.CatalogMgr;
import com.starrocks.server.GlobalStateMgr;
import com.starrocks.thrift.TCloudConfiguration;
import mockit.Expectations;
import mockit.Mocked;
import org.apache.iceberg.Table;
import org.apache.iceberg.aws.s3.S3FileIOProperties;
import org.apache.iceberg.io.FileIO;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

// The cloud configuration of an SSE-C Iceberg table: reads carry the key to BE, writes are rejected.
public class IcebergTableSinkTest {

    private static final String SSE_C_KEY =
            Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));
    private static final Map<String, String> SSE_C_PROPERTIES =
            Map.of("aws.s3.sse.type", "sse-c", "aws.s3.sse.customer_key", SSE_C_KEY);
    private static final Map<String, String> SESSION_PROPERTIES = Map.of(
            S3FileIOProperties.ACCESS_KEY_ID, "session-ak",
            S3FileIOProperties.SECRET_ACCESS_KEY, "session-sk",
            S3FileIOProperties.SESSION_TOKEN, "session-token");

    @Mocked
    private GlobalStateMgr globalStateMgr;
    @Mocked
    private ConnectorMgr connectorMgr;
    @Mocked
    private CatalogConnector connector;
    @Mocked
    private ConnectorMetadata metadata;
    @Mocked
    private CatalogMgr catalogMgr;
    @Mocked
    private Catalog catalog;
    @Mocked
    private IcebergTable icebergTable;
    @Mocked
    private Table nativeTable;
    @Mocked
    private FileIO fileIO;

    @Test
    public void testSseCWriteRejectedForNonRestCatalogWithoutStaticCreds() {
        Map<String, String> catalogProperties = new HashMap<>(SSE_C_PROPERTIES);
        catalogProperties.put("iceberg.catalog.type", "hive");
        CloudConfiguration catalogConfiguration = mockCatalog(catalogProperties,
                IcebergConnector.withIcebergSseProperties(catalogProperties), Map.of());
        Assertions.assertEquals(CloudType.DEFAULT, catalogConfiguration.getCloudType());

        assertWriteRejected();
    }

    @Test
    public void testSseCWriteRejectedForRestCatalogWithoutStaticCreds() {
        Map<String, String> serverProperties = Map.of(
                S3FileIOProperties.SSE_TYPE, S3FileIOProperties.SSE_TYPE_CUSTOM,
                S3FileIOProperties.SSE_KEY, SSE_C_KEY);
        mockCatalog(Map.of(), serverProperties, serverProperties);

        assertWriteRejected();
    }

    // A REST server can remove both spellings of SSE-C from the FileIO properties with null overrides.
    @Test
    public void testSseCWriteRejectedWhenFileIoDropsSseC() {
        CloudConfiguration catalogConfiguration = mockCatalog(SSE_C_PROPERTIES, SESSION_PROPERTIES, Map.of());
        Assertions.assertEquals(CloudType.DEFAULT, catalogConfiguration.getCloudType());

        Map<String, String> readProperties = thriftProperties(
                IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
        Assertions.assertEquals("session-ak", readProperties.get("aws.s3.access_key"));
        Assertions.assertFalse(readProperties.containsKey("aws.s3.sse.type"));
        assertWriteRejected();
    }

    @Test
    public void testSseCWriteRejectedWhenTableOverridesServerConfig() {
        Map<String, String> serverProperties = Map.of(
                S3FileIOProperties.SSE_TYPE, S3FileIOProperties.SSE_TYPE_CUSTOM,
                S3FileIOProperties.SSE_KEY, SSE_C_KEY);
        Map<String, String> ioProperties = new HashMap<>(SESSION_PROPERTIES);
        ioProperties.put(S3FileIOProperties.SSE_TYPE, S3FileIOProperties.SSE_TYPE_NONE);
        mockCatalog(Map.of(), ioProperties, serverProperties);

        Map<String, String> readProperties = thriftProperties(
                IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
        Assertions.assertEquals("session-ak", readProperties.get("aws.s3.access_key"));
        Assertions.assertFalse(readProperties.containsKey("aws.s3.sse.type"));
        assertWriteRejected();
    }

    @Test
    public void testWriteAllowedWithoutSseC() {
        mockCatalog(Map.of(), SESSION_PROPERTIES, Map.of());

        CloudConfiguration cloudConfiguration =
                IcebergUtil.getVendedCloudConfigurationForWrite("catalog", icebergTable);
        Assertions.assertEquals(CloudType.AWS, cloudConfiguration.getCloudType());
    }

    @Test
    public void testSseCWithVendedCredentialsFromFileIo() {
        Map<String, String> ioProperties = new HashMap<>(IcebergConnector.withIcebergSseProperties(SSE_C_PROPERTIES));
        ioProperties.putAll(SESSION_PROPERTIES);
        mockCatalog(SSE_C_PROPERTIES, ioProperties, Map.of());

        assertSseCWithKey("session-ak", IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
    }

    @Test
    public void testSseCWithVendedCredentialsFromCatalogConfig() {
        Map<String, String> ioProperties = IcebergConnector.withIcebergSseProperties(SSE_C_PROPERTIES);
        Map<String, String> serverProperties = new HashMap<>(ioProperties);
        serverProperties.putAll(SESSION_PROPERTIES);
        mockCatalog(SSE_C_PROPERTIES, ioProperties, serverProperties);

        assertSseCWithKey("session-ak", IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
    }

    @Test
    public void testSseCWithStaticCredentials() {
        Map<String, String> catalogProperties = new HashMap<>(SSE_C_PROPERTIES);
        catalogProperties.put("aws.s3.access_key", "ak");
        catalogProperties.put("aws.s3.secret_key", "sk");
        CloudConfiguration catalogConfiguration = mockCatalog(catalogProperties,
                IcebergConnector.withIcebergSseProperties(catalogProperties), Map.of());

        CloudConfiguration cloudConfiguration = IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable);
        Assertions.assertSame(catalogConfiguration, cloudConfiguration);
        assertSseCWithKey("ak", cloudConfiguration);
    }

    @Test
    public void testVendedCredentialsWithoutSseC() {
        mockCatalog(Map.of(), SESSION_PROPERTIES, Map.of());

        Map<String, String> readProperties = thriftProperties(
                IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
        Assertions.assertEquals("session-ak", readProperties.get("aws.s3.access_key"));
        Assertions.assertFalse(readProperties.containsKey("aws.s3.sse.type"));
    }

    // Mocks catalog "catalog" and its table: the stored properties, the table's FileIO properties and the
    // properties returned by getCatalogProperties(). Returns the catalog's cloud configuration.
    private CloudConfiguration mockCatalog(Map<String, String> catalogProperties, Map<String, String> ioProperties,
                                           Map<String, String> serverProperties) {
        CloudConfiguration catalogConfiguration =
                CloudConfigurationFactory.buildCloudConfigurationForStorage(catalogProperties);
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
                result = ioProperties;
                minTimes = 0;

                GlobalStateMgr.getCurrentState();
                result = globalStateMgr;
                minTimes = 0;

                globalStateMgr.getConnectorMgr();
                result = connectorMgr;
                minTimes = 0;

                globalStateMgr.getCatalogMgr();
                result = catalogMgr;
                minTimes = 0;

                catalogMgr.getCatalogByName("catalog");
                result = catalog;
                minTimes = 0;

                catalog.getConfig();
                result = catalogProperties;
                minTimes = 0;

                connectorMgr.getConnector("catalog");
                result = connector;
                minTimes = 0;

                connector.getMetadata();
                result = metadata;
                minTimes = 0;

                metadata.getCloudConfiguration();
                result = catalogConfiguration;
                minTimes = 0;

                metadata.getCatalogProperties();
                result = serverProperties;
                minTimes = 0;
            }
        };
        return catalogConfiguration;
    }

    private void assertWriteRejected() {
        StarRocksConnectorException e = Assertions.assertThrows(StarRocksConnectorException.class,
                () -> IcebergUtil.getVendedCloudConfigurationForWrite("catalog", icebergTable));
        Assertions.assertTrue(e.getMessage().contains("SSE-C"), e.getMessage());
    }

    private static void assertSseCWithKey(String accessKey, CloudConfiguration cloudConfiguration) {
        Map<String, String> properties = thriftProperties(cloudConfiguration);
        Assertions.assertEquals(accessKey, properties.get("aws.s3.access_key"));
        Assertions.assertEquals("sse-c", properties.get("aws.s3.sse.type"));
        Assertions.assertEquals(SSE_C_KEY, properties.get("aws.s3.sse.customer_key"));
        Assertions.assertEquals(AwsSseCUtil.computeMd5(Base64.getDecoder().decode(SSE_C_KEY)),
                properties.get("aws.s3.sse.customer_key_md5"));
    }

    private static Map<String, String> thriftProperties(CloudConfiguration cloudConfiguration) {
        TCloudConfiguration tCloudConfiguration = new TCloudConfiguration();
        cloudConfiguration.toThrift(tCloudConfiguration);
        return tCloudConfiguration.getCloud_properties();
    }
}
