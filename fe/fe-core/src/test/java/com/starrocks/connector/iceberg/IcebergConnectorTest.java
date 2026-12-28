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

import com.starrocks.connector.ConnectorContext;
import com.starrocks.connector.exception.StarRocksConnectorException;
import com.starrocks.connector.iceberg.rest.IcebergRESTCatalog;
import com.starrocks.connector.share.credential.AwsSseCUtil;
import com.starrocks.connector.share.credential.CloudConfigurationConstants;
import mockit.Mock;
import mockit.MockUp;
import org.apache.hadoop.conf.Configuration;
import org.apache.iceberg.aws.s3.S3FileIOProperties;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class IcebergConnectorTest {

    private static final String VALID_SSE_C_KEY =
            Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));

    @Test
    public void testWithIcebergSsePropertiesTranslatesToS3FileIO() {
        Map<String, String> properties = new HashMap<>();
        properties.put(CloudConfigurationConstants.AWS_S3_ACCESS_KEY, "ak");
        properties.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        properties.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_SSE_C_KEY);

        Map<String, String> result = IcebergConnector.withIcebergSseProperties(properties);

        // Original map is left untouched; a new augmented map is returned.
        Assertions.assertFalse(properties.containsKey(S3FileIOProperties.SSE_TYPE));
        Assertions.assertEquals(S3FileIOProperties.SSE_TYPE_CUSTOM, result.get(S3FileIOProperties.SSE_TYPE));
        Assertions.assertEquals(VALID_SSE_C_KEY, result.get(S3FileIOProperties.SSE_KEY));
        String expectedMd5 = AwsSseCUtil.computeMd5(Base64.getDecoder().decode(VALID_SSE_C_KEY));
        Assertions.assertEquals(expectedMd5, result.get(S3FileIOProperties.SSE_MD5));
    }

    @Test
    public void testWithIcebergSsePropertiesNoopWhenDisabled() {
        Map<String, String> properties = new HashMap<>();
        properties.put(CloudConfigurationConstants.AWS_S3_ACCESS_KEY, "ak");

        Map<String, String> result = IcebergConnector.withIcebergSseProperties(properties);

        Assertions.assertSame(properties, result);
        Assertions.assertFalse(result.containsKey(S3FileIOProperties.SSE_TYPE));
    }

    @Test
    public void testWithIcebergSsePropertiesRejectsMismatchedMd5() {
        Map<String, String> properties = new HashMap<>();
        properties.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        properties.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_SSE_C_KEY);
        properties.put(CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5, "wrong-md5");

        Assertions.assertThrows(IllegalArgumentException.class,
                () -> IcebergConnector.withIcebergSseProperties(properties));
    }

    @Test
    public void testWithIcebergSsePropertiesRejectsNativeSseConflict() {
        // Setting both the StarRocks aws.s3.sse.* and the Iceberg-native S3FileIO s3.sse.* keys is ambiguous.
        Map<String, String> properties = new HashMap<>();
        properties.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        properties.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_SSE_C_KEY);
        properties.put(S3FileIOProperties.SSE_KEY, "native-key");
        Assertions.assertThrows(StarRocksConnectorException.class,
                () -> IcebergConnector.withIcebergSseProperties(properties));

        properties.remove(S3FileIOProperties.SSE_KEY);
        properties.put("iceberg.catalog.S3.SSE.KEY", "native-key");
        Assertions.assertThrows(StarRocksConnectorException.class,
                () -> IcebergConnector.withIcebergSseProperties(properties));
    }

    private static Map<String, String> restProperties() {
        Map<String, String> properties = new HashMap<>();
        properties.put("iceberg.catalog.type", "rest");
        properties.put("enable_iceberg_metadata_cache", "false");
        return properties;
    }

    // A REST catalog without static AWS credentials, as used with vended credentials.
    private static Map<String, String> restSseCProperties() {
        Map<String, String> properties = restProperties();
        properties.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        properties.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_SSE_C_KEY);
        return properties;
    }

    // The constructor builds the native catalog, which for REST would contact the server.
    private static void mockRestCatalog(Map<String, String> nativeProperties) {
        new MockUp<IcebergRESTCatalog>() {
            @Mock
            public void $init(String name, Configuration conf, Map<String, String> properties) {
                nativeProperties.putAll(properties);
            }
        };
    }

    private static void createConnector(Map<String, String> properties) {
        new IcebergConnector(new ConnectorContext("ice", "iceberg", properties)).shutdown();
    }

    private static void assertRejected(Map<String, String> properties, String reason) {
        IllegalArgumentException error =
                Assertions.assertThrows(IllegalArgumentException.class, () -> createConnector(properties));
        Assertions.assertTrue(error.getMessage().contains(reason), error.getMessage());
    }

    @Test
    public void testSseCWithoutStaticCredentialsReachesNativeCatalog() {
        Map<String, String> nativeProperties = new HashMap<>();
        mockRestCatalog(nativeProperties);
        createConnector(restSseCProperties());

        Assertions.assertEquals(S3FileIOProperties.SSE_TYPE_CUSTOM, nativeProperties.get(S3FileIOProperties.SSE_TYPE));
        Assertions.assertEquals(VALID_SSE_C_KEY, nativeProperties.get(S3FileIOProperties.SSE_KEY));
        Assertions.assertEquals(AwsSseCUtil.computeMd5(Base64.getDecoder().decode(VALID_SSE_C_KEY)),
                nativeProperties.get(S3FileIOProperties.SSE_MD5));
    }

    @Test
    public void testSseCRejectsPlaintextEndpoint() {
        mockRestCatalog(new HashMap<>());
        for (String endpointKey : new String[] {"aws.s3.endpoint", "iceberg.catalog.aws.s3.endpoint",
                "Iceberg.Catalog.AWS.S3.Endpoint"}) {
            Map<String, String> properties = restSseCProperties();
            properties.put(endpointKey, "http://minio.example:9000");
            assertRejected(properties, "requires TLS");
        }

        Map<String, String> properties = restSseCProperties();
        properties.put("iceberg.catalog.aws.s3.endpoint", "https://minio.example:9000");
        Assertions.assertDoesNotThrow(() -> createConnector(properties));

        // BE reads aws.s3.endpoint, so an https override for the FE does not excuse it.
        properties.put("aws.s3.endpoint", "http://minio.example:9000");
        assertRejected(properties, "requires TLS");

        properties.put("aws.s3.endpoint", "https://minio.example:9000");
        properties.remove("iceberg.catalog.aws.s3.endpoint");
        properties.put("Iceberg.Catalog.AWS.S3.Endpoint", "http://minio.example:9000");
        assertRejected(properties, "requires TLS");
    }

    @Test
    public void testSseCInvalidKeyWithoutStaticCredentialsIsRejected() {
        Map<String, String> properties = restSseCProperties();
        properties.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, "too-short");
        assertRejected(properties, "256-bit");
    }

    @Test
    public void testIcebergSseCTypeIsRejected() {
        mockRestCatalog(new HashMap<>());
        for (String typeKey : new String[] {"s3.sse.type", "iceberg.catalog.s3.sse.type", "Iceberg.Catalog.S3.SSE.Type"}) {
            Map<String, String> properties = restProperties();
            properties.put(typeKey, " Custom ");
            assertRejectedByConnector(properties, "aws.s3.sse.type = sse-c and aws.s3.sse.customer_key");

            properties.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "none");
            assertRejectedByConnector(properties, "aws.s3.sse.type = sse-c and aws.s3.sse.customer_key");
        }
    }

    @Test
    public void testOtherIcebergSseTypesAreAccepted() {
        mockRestCatalog(new HashMap<>());
        for (String type : new String[] {"none", "s3", "kms", "dsse-kms"}) {
            Map<String, String> properties = restProperties();
            properties.put("iceberg.catalog.s3.sse.type", type);
            Assertions.assertDoesNotThrow(() -> createConnector(properties));
        }
    }

    @Test
    public void testPrefixedAwsSsePropertiesAreRejected() {
        mockRestCatalog(new HashMap<>());
        for (String key : new String[] {"iceberg.catalog.aws.s3.sse.type", "iceberg.catalog.aws.s3.sse.customer_key",
                "Iceberg.Catalog.AWS.S3.SSE.Customer_Key_MD5"}) {
            for (Map<String, String> properties : List.of(restProperties(), restSseCProperties())) {
                properties.put(key, VALID_SSE_C_KEY);
                StarRocksConnectorException error = assertRejectedByConnector(properties,
                        "'" + key + "' is not supported; set it without the 'iceberg.catalog.' prefix");
                Assertions.assertFalse(error.getMessage().contains(VALID_SSE_C_KEY), error.getMessage());
            }
        }
    }

    private static StarRocksConnectorException assertRejectedByConnector(Map<String, String> properties,
                                                                         String reason) {
        StarRocksConnectorException error =
                Assertions.assertThrows(StarRocksConnectorException.class, () -> createConnector(properties));
        Assertions.assertTrue(error.getMessage().contains(reason), error.getMessage());
        return error;
    }
}
