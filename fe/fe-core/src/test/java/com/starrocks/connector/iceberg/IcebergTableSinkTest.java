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
import com.starrocks.planner.DescriptorTable;
import com.starrocks.planner.IcebergScanNode;
import com.starrocks.planner.PlanNodeId;
import com.starrocks.server.CatalogMgr;
import com.starrocks.server.GlobalStateMgr;
import com.starrocks.thrift.TCloudConfiguration;
import mockit.Delegate;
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
import java.util.List;
import java.util.Map;

// The cloud configuration of an SSE-C Iceberg table: reads carry the key to BE or fail with the reason, writes are
// rejected.
public class IcebergTableSinkTest {

    private static final String SSE_C_KEY =
            Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));
    private static final String OTHER_SSE_C_KEY =
            Base64.getEncoder().encodeToString("abcdef0123456789abcdef0123456789".getBytes(StandardCharsets.UTF_8));
    private static final Map<String, String> STATIC_PROPERTIES =
            Map.of("aws.s3.access_key", "ak", "aws.s3.secret_key", "sk");
    private static final Map<String, String> SSE_C_PROPERTIES =
            Map.of("aws.s3.sse.type", "sse-c", "aws.s3.sse.customer_key", SSE_C_KEY);
    private static final Map<String, String> SESSION_PROPERTIES = Map.of(
            S3FileIOProperties.ACCESS_KEY_ID, "session-ak",
            S3FileIOProperties.SECRET_ACCESS_KEY, "session-sk",
            S3FileIOProperties.SESSION_TOKEN, "session-token");
    private static final String READ_REJECTED = "Reading Iceberg tables backed by SSE-C encrypted S3 needs an AWS "
            + "authentication method in the catalog, for example aws.s3.use_aws_sdk_default_behavior, or S3 "
            + "credentials vended by the REST catalog.";

    private String tableLocation = "s3://bucket/a";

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
        mockCatalog(catalogProperties, IcebergConnector.withIcebergSseProperties(catalogProperties), Map.of());

        assertSseCWithKey("ak", IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
    }

    // A REST server can send the key only in a table's FileIO properties, without session credentials.
    @Test
    public void testTableSseCKeyWithStaticKeys() {
        CloudConfiguration catalogConfiguration = mockCatalog(STATIC_PROPERTIES, tableSseC(SSE_C_KEY), Map.of());

        assertSseCWithKey("ak", IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
        // The catalog's configuration is shared by all its tables.
        Assertions.assertFalse(thriftProperties(catalogConfiguration).containsKey("aws.s3.sse.type"));
    }

    @Test
    public void testTableSseCKeyWithInstanceProfile() {
        mockCatalog(Map.of("aws.s3.use_instance_profile", "true"), tableSseC(SSE_C_KEY), Map.of());

        Map<String, String> readProperties = thriftProperties(
                IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
        Assertions.assertEquals("true", readProperties.get("aws.s3.use_instance_profile"));
        Assertions.assertEquals(SSE_C_KEY, readProperties.get("aws.s3.sse.customer_key"));
    }

    @Test
    public void testTableSseCKeyWinsOverCatalogKey() {
        Map<String, String> catalogProperties = new HashMap<>(SSE_C_PROPERTIES);
        catalogProperties.putAll(STATIC_PROPERTIES);
        Map<String, String> ioProperties =
                new HashMap<>(IcebergConnector.withIcebergSseProperties(catalogProperties));
        ioProperties.putAll(tableSseC(OTHER_SSE_C_KEY));
        CloudConfiguration catalogConfiguration = mockCatalog(catalogProperties, ioProperties, Map.of());
        Map<String, String> catalogThrift = thriftProperties(catalogConfiguration);
        String catalogConfString = catalogConfiguration.toConfString();

        assertSseCWithKey("ak", OTHER_SSE_C_KEY, IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
        Assertions.assertEquals(catalogThrift, thriftProperties(catalogConfiguration));
        Assertions.assertEquals(catalogConfString, catalogConfiguration.toConfString());
    }

    @Test
    public void testTableSseNoneDropsCatalogSseC() {
        Map<String, String> catalogProperties = new HashMap<>(SSE_C_PROPERTIES);
        catalogProperties.putAll(STATIC_PROPERTIES);
        Map<String, String> ioProperties =
                new HashMap<>(IcebergConnector.withIcebergSseProperties(catalogProperties));
        ioProperties.put(S3FileIOProperties.SSE_TYPE, S3FileIOProperties.SSE_TYPE_NONE);
        CloudConfiguration catalogConfiguration = mockCatalog(catalogProperties, ioProperties, Map.of());
        Map<String, String> catalogThrift = thriftProperties(catalogConfiguration);
        String catalogConfString = catalogConfiguration.toConfString();

        Map<String, String> readProperties = thriftProperties(
                IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
        Assertions.assertEquals("ak", readProperties.get("aws.s3.access_key"));
        Assertions.assertFalse(readProperties.containsKey("aws.s3.sse.type"));
        assertWriteRejected();
        Assertions.assertEquals(catalogThrift, thriftProperties(catalogConfiguration));
        Assertions.assertEquals(catalogConfString, catalogConfiguration.toConfString());
    }

    @Test
    public void testTableWithoutSseTypeKeepsCatalogConfiguration() {
        Map<String, String> catalogProperties = new HashMap<>(SSE_C_PROPERTIES);
        catalogProperties.putAll(STATIC_PROPERTIES);
        CloudConfiguration catalogConfiguration = mockCatalog(catalogProperties, Map.of(), Map.of());

        Assertions.assertSame(catalogConfiguration,
                IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
    }

    @Test
    public void testTableSseCKeyWinsOverServerConfigKey() {
        Map<String, String> serverProperties =
                new HashMap<>(IcebergConnector.withIcebergSseProperties(SSE_C_PROPERTIES));
        serverProperties.putAll(SESSION_PROPERTIES);
        mockCatalog(Map.of(), tableSseC(OTHER_SSE_C_KEY), serverProperties);

        assertSseCWithKey("session-ak", OTHER_SSE_C_KEY,
                IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
    }

    @Test
    public void testTableSseCKeyRejectedOnPlaintextEndpoint() {
        Map<String, String> catalogProperties = new HashMap<>(STATIC_PROPERTIES);
        catalogProperties.put("aws.s3.endpoint", "http://minio.example:9000");
        mockCatalog(catalogProperties, tableSseC(SSE_C_KEY), Map.of());

        assertPlaintextTableSseCRejected();
    }

    @Test
    public void testTableSseCKeyRejectedOnPlaintextServerEndpoint() {
        Map<String, String> serverProperties = new HashMap<>(SESSION_PROPERTIES);
        serverProperties.put("aws.s3.endpoint", "http://minio.example:9000");
        mockCatalog(Map.of(), tableSseC(SSE_C_KEY), serverProperties);

        assertPlaintextTableSseCRejected();
    }

    // ALTER CATALOG can replace the stored properties while a query still holds the previous connector.
    @Test
    public void testTableSseCKeyKeepsCapturedConfiguration() {
        Map<String, String> capturedProperties = new HashMap<>(STATIC_PROPERTIES);
        capturedProperties.put("aws.s3.region", "us-west-2");
        capturedProperties.put("aws.s3.endpoint", "https://old.example:9000");
        capturedProperties.put("aws.s3.iam_role_arn", "arn:aws:iam::123456789012:role/old");
        mockCatalog(capturedProperties, tableSseC(SSE_C_KEY), Map.of());
        new Expectations() {
            {
                catalog.getConfig();
                result = Map.of("aws.s3.access_key", "new-ak", "aws.s3.secret_key", "new-sk",
                        "aws.s3.region", "eu-west-1", "aws.s3.endpoint", "https://new.example:9000",
                        "aws.s3.iam_role_arn", "arn:aws:iam::123456789012:role/new");
                minTimes = 0;
            }
        };

        CloudConfiguration cloudConfiguration = IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable);
        assertSseCWithKey("ak", cloudConfiguration);
        Map<String, String> readProperties = thriftProperties(cloudConfiguration);
        Assertions.assertEquals("us-west-2", readProperties.get("aws.s3.region"));
        Assertions.assertEquals("https://old.example:9000", readProperties.get("aws.s3.endpoint"));
        Assertions.assertEquals("arn:aws:iam::123456789012:role/old", readProperties.get("aws.s3.iam_role_arn"));
    }

    @Test
    public void testTableSseCKeyWithoutCatalogEntry() {
        mockCatalog(STATIC_PROPERTIES, tableSseC(SSE_C_KEY), Map.of());
        new Expectations() {
            {
                catalogMgr.getCatalogByName("catalog");
                result = null;
                minTimes = 0;
            }
        };

        assertSseCWithKey("ak", IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
    }

    @Test
    public void testTableSseCWithoutAwsAuthenticationKeepsDefaultConfiguration() {
        CloudConfiguration catalogConfiguration = mockCatalog(Map.of(), tableSseC("c2hvcnQ="), Map.of());

        CloudConfiguration cloudConfiguration = IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable);
        Assertions.assertSame(catalogConfiguration, cloudConfiguration);
        Assertions.assertEquals(CloudType.DEFAULT, cloudConfiguration.getCloudType());
    }

    @Test
    public void testInvalidTableSseCKeyWithStaticKeys() {
        Map<String, String> ioProperties = tableSseC("c2hvcnQ=");
        mockCatalog(STATIC_PROPERTIES, ioProperties, Map.of());

        assertInvalidTableSseC(ioProperties);
    }

    @Test
    public void testInvalidTableSseCKeyWithServerConfig() {
        Map<String, String> ioProperties = tableSseC("c2hvcnQ=");
        mockCatalog(Map.of(), ioProperties, SESSION_PROPERTIES);

        assertInvalidTableSseC(ioProperties);
    }

    @Test
    public void testMismatchedTableSseCMd5WithStaticKeys() {
        Map<String, String> ioProperties = mismatchedTableSseC();
        mockCatalog(STATIC_PROPERTIES, ioProperties, Map.of());

        assertInvalidTableSseC(ioProperties);
    }

    @Test
    public void testMismatchedTableSseCMd5WithServerConfig() {
        Map<String, String> ioProperties = mismatchedTableSseC();
        mockCatalog(Map.of(), ioProperties, SESSION_PROPERTIES);

        assertInvalidTableSseC(ioProperties);
    }

    @Test
    public void testVendedCredentialsWithoutSseC() {
        mockCatalog(Map.of(), SESSION_PROPERTIES, Map.of());

        Map<String, String> readProperties = thriftProperties(
                IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
        Assertions.assertEquals("session-ak", readProperties.get("aws.s3.access_key"));
        Assertions.assertFalse(readProperties.containsKey("aws.s3.sse.type"));
    }

    @Test
    public void testSseCReadWithoutAwsAuthenticationRejectedForCatalog() {
        mockCatalog(SSE_C_PROPERTIES, Map.of(), Map.of());

        assertReadRejected();
    }

    @Test
    public void testSseCReadWithoutAwsAuthenticationRejectedForServerConfig() {
        mockCatalog(Map.of(), Map.of(),
                Map.of(S3FileIOProperties.SSE_TYPE, S3FileIOProperties.SSE_TYPE_CUSTOM,
                        S3FileIOProperties.SSE_KEY, SSE_C_KEY));

        assertReadRejected();
    }

    @Test
    public void testSseCReadWithoutAwsAuthenticationRejectedForTable() {
        for (Map<String, String> ioProperties : List.of(tableSseC(SSE_C_KEY),
                Map.of(S3FileIOProperties.SSE_TYPE, " CUSTOM "),
                Map.of("aws.s3.sse.type", "sse-c"))) {
            mockCatalog(Map.of(), ioProperties, Map.of());

            assertReadRejected();
        }
    }

    // A table with its own s3.sse.type decides alone, as for the SSE-C settings that BE gets.
    @Test
    public void testTableSseTypeDecidesReadRejection() {
        for (String sseType : new String[] {S3FileIOProperties.SSE_TYPE_NONE, S3FileIOProperties.SSE_TYPE_S3}) {
            CloudConfiguration catalogConfiguration = mockCatalog(SSE_C_PROPERTIES,
                    Map.of(S3FileIOProperties.SSE_TYPE, sseType, "aws.s3.sse.type", "sse-c"),
                    Map.of(S3FileIOProperties.SSE_TYPE, S3FileIOProperties.SSE_TYPE_CUSTOM));

            Assertions.assertSame(catalogConfiguration,
                    IcebergUtil.getVendedCloudConfigurationForRead("catalog", icebergTable));
        }
    }

    @Test
    public void testReadWithoutSseCKeepsDefaultConfiguration() {
        CloudConfiguration catalogConfiguration = mockCatalog(Map.of(), Map.of(), Map.of());

        Assertions.assertSame(catalogConfiguration,
                IcebergUtil.getVendedCloudConfigurationForRead("catalog", icebergTable));
        Assertions.assertEquals(CloudType.DEFAULT, catalogConfiguration.getCloudType());
    }

    // The location matters only when SSE-C is requested.
    @Test
    public void testReadWithoutSseCNeedsNoLocation() {
        CloudConfiguration catalogConfiguration = mockCatalog(Map.of(), Map.of(), Map.of());
        tableLocation = null;

        Assertions.assertSame(catalogConfiguration,
                IcebergUtil.getVendedCloudConfigurationForRead("catalog", icebergTable));
    }

    // An SSE-C catalog can also hold tables on another storage.
    @Test
    public void testSseCReadRejectedForS3LocationsOnly() {
        CloudConfiguration catalogConfiguration = mockCatalog(SSE_C_PROPERTIES, Map.of(), Map.of());

        for (String location : new String[] {"s3://bucket/a", "s3a://bucket/a", "s3n://bucket/a", "S3://bucket/a"}) {
            tableLocation = location;
            assertReadRejected();
        }
        for (String location : new String[] {"hdfs://host/a", "file:///tmp/a", "oss://bucket/a", "/tmp/s3://a",
                "s3express://bucket/a"}) {
            tableLocation = location;
            Assertions.assertSame(catalogConfiguration,
                    IcebergUtil.getVendedCloudConfigurationForRead("catalog", icebergTable));
        }
    }

    @Test
    public void testSseCReadWithAwsAuthentication() {
        Map<String, String> catalogProperties = new HashMap<>(SSE_C_PROPERTIES);
        catalogProperties.putAll(STATIC_PROPERTIES);
        mockCatalog(catalogProperties, IcebergConnector.withIcebergSseProperties(catalogProperties), Map.of());

        assertSseCWithKey("ak", IcebergUtil.getVendedCloudConfigurationForRead("catalog", icebergTable));
    }

    // BE sends the SSE-C key only with an AWS configuration, so another cloud's configuration can't read S3 either.
    @Test
    public void testSseCReadWithVendedCredentialsOfOtherClouds() {
        for (Map.Entry<Map<String, String>, String> cloud : Map.of(
                Map.of("gcs.oauth2.token", "gcs-token"), "gs://bucket/a",
                Map.of("adls.sas-token.account.dfs.core.windows.net", "sas-token"),
                "abfss://container@account.dfs.core.windows.net/a").entrySet()) {
            mockCatalog(SSE_C_PROPERTIES, cloud.getKey(), Map.of());

            tableLocation = "s3://bucket/a";
            assertReadRejected();
            for (String location : new String[] {cloud.getValue(), "hdfs://host/a"}) {
                tableLocation = location;
                CloudConfiguration cloudConfiguration =
                        IcebergUtil.getVendedCloudConfigurationForRead("catalog", icebergTable);
                Assertions.assertNotEquals(CloudType.DEFAULT, cloudConfiguration.getCloudType());
                Assertions.assertNotEquals(CloudType.AWS, cloudConfiguration.getCloudType());
            }
        }
    }

    @Test
    public void testSseCReadWithOwnSettingsOfOtherStorages() {
        for (Map<String, String> ownProperties : List.of(
                Map.of("hadoop.security.authentication", "simple", "username", "user"),
                Map.of("azure.blob.storage_account", "account", "azure.blob.shared_key", "key"))) {
            Map<String, String> catalogProperties = new HashMap<>(SSE_C_PROPERTIES);
            catalogProperties.putAll(ownProperties);
            CloudConfiguration catalogConfiguration = mockCatalog(catalogProperties, Map.of(), Map.of());
            Assertions.assertNotEquals(CloudType.DEFAULT, catalogConfiguration.getCloudType());
            Assertions.assertNotEquals(CloudType.AWS, catalogConfiguration.getCloudType());

            tableLocation = "s3a://bucket/a";
            assertReadRejected();
            tableLocation = "hdfs://host/a";
            Assertions.assertSame(catalogConfiguration,
                    IcebergUtil.getVendedCloudConfigurationForRead("catalog", icebergTable));
        }
    }

    @Test
    public void testScanNodeRejectsSseCReadWithoutAwsAuthentication() {
        mockCatalog(SSE_C_PROPERTIES, Map.of(), Map.of());
        new Expectations() {
            {
                icebergTable.getCatalogName();
                result = "catalog";
            }
        };
        var tupleDescriptor = new DescriptorTable().createTupleDescriptor("scan");
        tupleDescriptor.setTable(icebergTable);

        StarRocksConnectorException e = Assertions.assertThrows(StarRocksConnectorException.class,
                () -> new IcebergScanNode(new PlanNodeId(0), tupleDescriptor, "IcebergScanNode",
                        IcebergTableMORParams.EMPTY, IcebergMORParams.EMPTY, null));
        Assertions.assertEquals(READ_REJECTED, e.getMessage());
    }

    // Mocks catalog "catalog" and its table: the stored properties, the table's FileIO properties and the
    // properties returned by getCatalogProperties(). Returns the catalog's cloud configuration.
    private CloudConfiguration mockCatalog(Map<String, String> catalogProperties, Map<String, String> ioProperties,
                                           Map<String, String> serverProperties) {
        CloudConfiguration catalogConfiguration =
                CloudConfigurationFactory.buildCloudConfigurationForStorage(catalogProperties);
        new Expectations() {
            {
                nativeTable.location();
                result = new Delegate<String>() {
                    String location() {
                        return tableLocation;
                    }
                };
                minTimes = 0;

                icebergTable.getNativeTable();
                result = nativeTable;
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

    private void assertReadRejected() {
        StarRocksConnectorException e = Assertions.assertThrows(StarRocksConnectorException.class,
                () -> IcebergUtil.getVendedCloudConfigurationForRead("catalog", icebergTable));
        Assertions.assertEquals(READ_REJECTED, e.getMessage());
        // Writes keep their own message.
        assertWriteRejected();
    }

    private void assertWriteRejected() {
        StarRocksConnectorException e = Assertions.assertThrows(StarRocksConnectorException.class,
                () -> IcebergUtil.getVendedCloudConfigurationForWrite("catalog", icebergTable));
        Assertions.assertTrue(e.getMessage().startsWith("Writing to Iceberg tables backed by SSE-C"), e.getMessage());
    }

    private void assertPlaintextTableSseCRejected() {
        IllegalArgumentException e = Assertions.assertThrows(IllegalArgumentException.class,
                () -> IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
        Assertions.assertTrue(e.getMessage().startsWith("Invalid SSE-C settings in the table's s3.sse.* properties: "),
                e.getMessage());
        Assertions.assertTrue(e.getMessage().contains("requires TLS"), e.getMessage());
    }

    private void assertInvalidTableSseC(Map<String, String> ioProperties) {
        IllegalArgumentException e = Assertions.assertThrows(IllegalArgumentException.class,
                () -> IcebergUtil.getVendedCloudConfiguration("catalog", icebergTable));
        Assertions.assertTrue(e.getMessage().startsWith("Invalid SSE-C settings in the table's s3.sse.* properties: "),
                e.getMessage());
        Assertions.assertFalse(e.getMessage().contains(ioProperties.get(S3FileIOProperties.SSE_KEY)), e.getMessage());
        Assertions.assertFalse(e.getMessage().contains(ioProperties.get(S3FileIOProperties.SSE_MD5)), e.getMessage());
    }

    private static Map<String, String> mismatchedTableSseC() {
        Map<String, String> properties = new HashMap<>(tableSseC(SSE_C_KEY));
        properties.put(S3FileIOProperties.SSE_MD5, tableSseC(OTHER_SSE_C_KEY).get(S3FileIOProperties.SSE_MD5));
        return properties;
    }

    private static Map<String, String> tableSseC(String key) {
        return Map.of(S3FileIOProperties.SSE_TYPE, S3FileIOProperties.SSE_TYPE_CUSTOM,
                S3FileIOProperties.SSE_KEY, key,
                S3FileIOProperties.SSE_MD5, AwsSseCUtil.computeMd5(Base64.getDecoder().decode(key)));
    }

    private static void assertSseCWithKey(String accessKey, CloudConfiguration cloudConfiguration) {
        assertSseCWithKey(accessKey, SSE_C_KEY, cloudConfiguration);
    }

    private static void assertSseCWithKey(String accessKey, String sseCKey, CloudConfiguration cloudConfiguration) {
        Map<String, String> properties = thriftProperties(cloudConfiguration);
        Assertions.assertEquals(accessKey, properties.get("aws.s3.access_key"));
        Assertions.assertEquals("sse-c", properties.get("aws.s3.sse.type"));
        Assertions.assertEquals(sseCKey, properties.get("aws.s3.sse.customer_key"));
        Assertions.assertEquals(AwsSseCUtil.computeMd5(Base64.getDecoder().decode(sseCKey)),
                properties.get("aws.s3.sse.customer_key_md5"));
    }

    private static Map<String, String> thriftProperties(CloudConfiguration cloudConfiguration) {
        TCloudConfiguration tCloudConfiguration = new TCloudConfiguration();
        cloudConfiguration.toThrift(tCloudConfiguration);
        return tCloudConfiguration.getCloud_properties();
    }
}
