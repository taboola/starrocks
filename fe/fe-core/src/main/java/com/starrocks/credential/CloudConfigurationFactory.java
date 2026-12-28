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

package com.starrocks.credential;

import com.google.common.collect.ImmutableList;
import com.starrocks.common.StarRocksException;
import com.starrocks.connector.share.credential.CloudConfigurationConstants;
import com.starrocks.credential.aliyun.AliyunCloudConfigurationProvider;
import com.starrocks.credential.aws.AwsCloudConfiguration;
import com.starrocks.credential.aws.AwsCloudConfigurationProvider;
import com.starrocks.credential.aws.AwsCloudCredential;
import com.starrocks.credential.azure.AzureCloudConfigurationProvider;
import com.starrocks.credential.gcp.GCPCloudConfigurationProvider;
import com.starrocks.credential.hdfs.HDFSCloudConfigurationProvider;
import com.starrocks.credential.hdfs.StrictHDFSCloudConfigurationProvider;
import com.starrocks.credential.tencent.TencentCloudConfigurationProvider;
import com.starrocks.fs.azure.AzBlobURI;
import org.apache.hadoop.hive.conf.HiveConf;
import org.apache.iceberg.aws.AwsClientProperties;
import org.apache.iceberg.aws.s3.S3FileIOProperties;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.util.HashMap;
import java.util.Map;

import static com.starrocks.credential.azure.AzureCloudConfigurationProvider.ADLS_ENDPOINT;
import static com.starrocks.credential.azure.AzureCloudConfigurationProvider.ADLS_SAS_TOKEN;
import static com.starrocks.credential.azure.AzureCloudConfigurationProvider.BLOB_ENDPOINT;
import static com.starrocks.credential.gcp.GCPCloudConfigurationProvider.GCS_ACCESS_TOKEN;
import static com.starrocks.credential.gcp.GCPCloudConfigurationProvider.GCS_ACCESS_TOKEN_EXPIRES_AT;

public class CloudConfigurationFactory {
    private static final Logger LOG = LogManager.getLogger(CloudConfigurationFactory.class);
    static ImmutableList<CloudConfigurationProvider> cloudConfigurationFactoryChain = ImmutableList.of(
            new AwsCloudConfigurationProvider(),
            new AzureCloudConfigurationProvider(),
            new GCPCloudConfigurationProvider(),
            new AliyunCloudConfigurationProvider(),
            new TencentCloudConfigurationProvider(),
            new HDFSCloudConfigurationProvider(),
            (Map<String, String> properties) -> new CloudConfiguration());

    static ImmutableList<CloudConfigurationProvider> strictCloudConfigurationFactoryChain = ImmutableList.of(
            new AwsCloudConfigurationProvider(),
            new AzureCloudConfigurationProvider(),
            new GCPCloudConfigurationProvider(),
            new AliyunCloudConfigurationProvider(),
            new TencentCloudConfigurationProvider(),
            new HDFSCloudConfigurationProvider(),
            new StrictHDFSCloudConfigurationProvider(),
            (Map<String, String> properties) -> new CloudConfiguration());

    public static CloudConfiguration buildCloudConfigurationForStorage(Map<String, String> properties) {
        return buildCloudConfigurationForStorage(properties, false);
    }

    public static CloudConfiguration buildCloudConfigurationForStorage(Map<String, String> properties, boolean strictMode) {
        ImmutableList<CloudConfigurationProvider> factories = cloudConfigurationFactoryChain;
        if (strictMode) {
            factories = strictCloudConfigurationFactoryChain;
        }
        for (CloudConfigurationProvider factory : factories) {
            CloudConfiguration cloudConfiguration = factory.build(properties);
            if (cloudConfiguration != null) {
                cloudConfiguration.loadCommonFields(properties);
                return cloudConfiguration;
            }
        }
        // Should never reach here.
        return null;
    }

    public static AwsCloudCredential buildGlueCloudCredential(HiveConf hiveConf) {
        for (CloudConfigurationProvider factory : cloudConfigurationFactoryChain) {
            if (factory instanceof AwsCloudConfigurationProvider) {
                AwsCloudConfigurationProvider provider = ((AwsCloudConfigurationProvider) factory);
                return provider.buildGlueCloudCredential(hiveConf);
            }
        }
        // Should never reach here.
        return null;
    }

    public static CloudConfiguration buildCloudConfigurationForVendedCredentials(Map<String, String> properties,
                                                                                 String path) {
        CloudConfiguration cloudConfiguration = buildCloudConfigurationForAWSVendedCredentials(properties);
        if (cloudConfiguration.getCloudType() != CloudType.DEFAULT) {
            return cloudConfiguration;
        }

        cloudConfiguration = buildCloudConfigurationForAzureVendedCredentials(properties, path);
        if (cloudConfiguration.getCloudType() != CloudType.DEFAULT) {
            return cloudConfiguration;
        }

        cloudConfiguration = buildCloudConfigurationForGCSVendedCredentials(properties, path);
        return cloudConfiguration;
    }

    public static CloudConfiguration buildCloudConfigurationForAWSVendedCredentials(Map<String, String> properties) {
        Map<String, String> copiedProperties = new HashMap<>();
        String sessionAk = properties.getOrDefault(S3FileIOProperties.ACCESS_KEY_ID, null);
        String sessionSk = properties.getOrDefault(S3FileIOProperties.SECRET_ACCESS_KEY, null);
        String sessionToken = properties.getOrDefault(S3FileIOProperties.SESSION_TOKEN, null);
        String region = properties.getOrDefault(AwsClientProperties.CLIENT_REGION,
                properties.getOrDefault(CloudConfigurationConstants.AWS_S3_REGION, null));
        String enablePathStyle = properties.getOrDefault(S3FileIOProperties.PATH_STYLE_ACCESS,
                properties.getOrDefault(CloudConfigurationConstants.AWS_S3_ENABLE_PATH_STYLE_ACCESS, null));
        String endpoint = properties.getOrDefault(S3FileIOProperties.ENDPOINT,
                properties.getOrDefault(CloudConfigurationConstants.AWS_S3_ENDPOINT, null));
        if (sessionAk != null && sessionSk != null && sessionToken != null) {
            copiedProperties.put(CloudConfigurationConstants.AWS_S3_ACCESS_KEY, sessionAk);
            copiedProperties.put(CloudConfigurationConstants.AWS_S3_SECRET_KEY, sessionSk);
            copiedProperties.put(CloudConfigurationConstants.AWS_S3_SESSION_TOKEN, sessionToken);
            if (region != null) {
                copiedProperties.put(CloudConfigurationConstants.AWS_S3_REGION, region);
            }
            if (endpoint != null) {
                copiedProperties.put(CloudConfigurationConstants.AWS_S3_ENDPOINT, endpoint);
            }
            if (enablePathStyle != null) {
                copiedProperties.put(CloudConfigurationConstants.AWS_S3_ENABLE_PATH_STYLE_ACCESS, enablePathStyle);
            }
        }
        copySseCProperties(properties, copiedProperties);
        try {
            return buildCloudConfigurationForStorage(copiedProperties);
        } catch (IllegalArgumentException e) {
            if (!isNativeCustomSseType(properties.get(S3FileIOProperties.SSE_TYPE))) {
                throw e;
            }
            throw invalidTableSseC(e);
        }
    }

    private static IllegalArgumentException invalidTableSseC(IllegalArgumentException cause) {
        return new IllegalArgumentException(
                "Invalid SSE-C settings in the table's s3.sse.* properties: " + cause.getMessage(), cause);
    }

    // s3.sse.type, which the FE's S3FileIO follows, takes precedence over aws.s3.sse.*, so BE uses the same key.
    private static void copySseCProperties(Map<String, String> source, Map<String, String> target) {
        String nativeType = source.get(S3FileIOProperties.SSE_TYPE);
        if (isNativeCustomSseType(nativeType)) {
            target.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE,
                    CloudConfigurationConstants.AWS_S3_SSE_TYPE_SSE_C);
            putIfPresent(source, S3FileIOProperties.SSE_KEY,
                    target, CloudConfigurationConstants.AWS_S3_SSE_KEY);
            putIfPresent(source, S3FileIOProperties.SSE_MD5,
                    target, CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5);
        } else if (nativeType == null && source.get(CloudConfigurationConstants.AWS_S3_SSE_TYPE) != null) {
            target.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE,
                    source.get(CloudConfigurationConstants.AWS_S3_SSE_TYPE));
            putIfPresent(source, CloudConfigurationConstants.AWS_S3_SSE_KEY,
                    target, CloudConfigurationConstants.AWS_S3_SSE_KEY);
            putIfPresent(source, CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5,
                    target, CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5);
        }
    }

    // The FE reads a table with the s3.sse.* of its FileIO, so when those are set BE takes SSE-C from them only.
    public static CloudConfiguration withTableSseC(CloudConfiguration configuration,
                                                   Map<String, String> tableProperties) {
        if (!tableProperties.containsKey(S3FileIOProperties.SSE_TYPE)
                || !(configuration instanceof AwsCloudConfiguration)) {
            return configuration;
        }
        Map<String, String> sseProperties = new HashMap<>();
        copySseCProperties(tableProperties, sseProperties);
        try {
            return ((AwsCloudConfiguration) configuration).withSseC(sseProperties);
        } catch (IllegalArgumentException e) {
            throw invalidTableSseC(e);
        }
    }

    public static boolean isNativeCustomSseType(String sseType) {
        return sseType != null && S3FileIOProperties.SSE_TYPE_CUSTOM.equalsIgnoreCase(sseType.trim());
    }

    private static void putIfPresent(Map<String, String> source, String sourceKey,
            Map<String, String> target, String targetKey) {
        String value = source.get(sourceKey);
        if (value != null) {
            target.put(targetKey, value);
        }
    }

    public static CloudConfiguration buildCloudConfigurationForAzureVendedCredentials(Map<String, String> properties,
                                                                                      String path) {
        Map<String, String> copiedProperties = new HashMap<>();
        for (Map.Entry<String, String> entry : properties.entrySet()) {
            if (entry.getKey().startsWith(ADLS_SAS_TOKEN) && entry.getKey().endsWith(ADLS_ENDPOINT)) {
                String endpoint = entry.getKey().substring(ADLS_SAS_TOKEN.length());
                copiedProperties.put(CloudConfigurationConstants.AZURE_ADLS2_ENDPOINT, endpoint);
                copiedProperties.put(CloudConfigurationConstants.AZURE_ADLS2_SAS_TOKEN, entry.getValue());
                break;
            } else if (entry.getKey().startsWith(ADLS_SAS_TOKEN) && entry.getKey().endsWith(BLOB_ENDPOINT)) {
                try {
                    AzBlobURI uri = AzBlobURI.parse(path);
                    copiedProperties.put(CloudConfigurationConstants.AZURE_BLOB_STORAGE_ACCOUNT, uri.getAccount());
                    copiedProperties.put(CloudConfigurationConstants.AZURE_BLOB_CONTAINER, uri.getContainer());
                    copiedProperties.put(CloudConfigurationConstants.AZURE_BLOB_SAS_TOKEN, entry.getValue());
                    break;
                } catch (StarRocksException e) {
                    Map<String, String> maskedProperties = new HashMap<>(properties);
                    CredentialUtil.maskCredential(maskedProperties);
                    String errorMessage = String.format("Failed to parse azure blob file for path: %s, properties: %s",
                            path, maskedProperties);
                    LOG.error(errorMessage, e);
                }
            }
        }
        return buildCloudConfigurationForStorage(copiedProperties);
    }

    public static CloudConfiguration buildCloudConfigurationForGCSVendedCredentials(Map<String, String> properties,
                                                                                    String path) {
        Map<String, String> copiedProperties = new HashMap<>();
        for (Map.Entry<String, String> entry : properties.entrySet()) {
            if (entry.getKey().equals(GCS_ACCESS_TOKEN)) {
                copiedProperties.put(GCS_ACCESS_TOKEN, entry.getValue());
                copiedProperties.put(GCS_ACCESS_TOKEN_EXPIRES_AT, properties.getOrDefault(GCS_ACCESS_TOKEN_EXPIRES_AT,
                        String.valueOf(Long.MAX_VALUE)));
                break;
            }
        }
        return buildCloudConfigurationForStorage(copiedProperties);
    }
}