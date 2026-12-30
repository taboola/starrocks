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

package com.starrocks.connector.share.iceberg;

import com.starrocks.connector.share.credential.AwsSseCUtil;
import org.apache.hadoop.conf.Configuration;
import org.apache.iceberg.io.ResolvingFileIO;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.s3.S3AsyncClient;
import software.amazon.awssdk.services.s3.S3Client;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

public class IcebergAwsClientFactoryTest {

    private static IcebergAwsClientFactory factory(String sseType, String endpoint) {
        IcebergAwsClientFactory factory = new IcebergAwsClientFactory();
        factory.initialize(Map.of(
                "aws.s3.access_key", "ak",
                "aws.s3.secret_key", "sk",
                "aws.s3.region", "us-east-1",
                "aws.s3.endpoint", endpoint,
                "s3.sse.type", sseType));
        return factory;
    }

    @Test
    public void testSseCRejectedOnPlaintextEndpoint() {
        IcebergAwsClientFactory factory = factory(" Custom ", "HTTP://minio.example:9000");

        IllegalArgumentException e = Assertions.assertThrows(IllegalArgumentException.class, factory::s3);
        Assertions.assertTrue(e.getMessage().contains("requires TLS"), e.getMessage());
        IllegalArgumentException asyncError =
                Assertions.assertThrows(IllegalArgumentException.class, factory::s3Async);
        Assertions.assertTrue(asyncError.getMessage().contains("requires TLS"), asyncError.getMessage());
    }

    // A failure of initialize() would make ResolvingFileIO read through HadoopFileIO, past the check.
    @Test
    public void testResolvingFileIODoesNotFallBack() {
        byte[] rawKey = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
        try (ResolvingFileIO fileIO = new ResolvingFileIO()) {
            fileIO.setConf(new Configuration());
            fileIO.initialize(Map.of(
                    "client.factory", IcebergAwsClientFactory.class.getName(),
                    "aws.s3.region", "us-east-1",
                    "aws.s3.endpoint", "http://minio.example:9000",
                    "s3.sse.type", "custom",
                    "s3.sse.key", Base64.getEncoder().encodeToString(rawKey),
                    "s3.sse.md5", AwsSseCUtil.computeMd5(rawKey)));

            IllegalArgumentException e = Assertions.assertThrows(IllegalArgumentException.class,
                    () -> fileIO.newInputFile("s3://bucket/a"));
            Assertions.assertTrue(e.getMessage().contains("requires TLS"), e.getMessage());
        }
    }

    @Test
    public void testClientsBuiltWithTlsOrWithoutSseC() {
        for (IcebergAwsClientFactory factory : new IcebergAwsClientFactory[] {
                factory("custom", "https://minio.example:9000"),
                factory("kms", "http://minio.example:9000")}) {
            try (S3Client client = factory.s3(); S3AsyncClient asyncClient = factory.s3Async()) {
                Assertions.assertNotNull(client);
                Assertions.assertNotNull(asyncClient);
            }
        }
    }
}
