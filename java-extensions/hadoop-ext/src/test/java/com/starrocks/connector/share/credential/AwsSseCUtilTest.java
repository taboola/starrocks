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

package com.starrocks.connector.share.credential;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public class AwsSseCUtilTest {

    // A valid SSE-C key is a base64-encoded 256-bit (32-byte) value.
    private static final String VALID_KEY =
            Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));

    @Test
    public void testIsSseCEnabled() {
        Assertions.assertFalse(AwsSseCUtil.isSseCEnabled(new HashMap<>()));

        Map<String, String> none = new HashMap<>();
        none.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "none");
        Assertions.assertFalse(AwsSseCUtil.isSseCEnabled(none));

        Map<String, String> enabled = new HashMap<>();
        enabled.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "SSE-C");
        Assertions.assertTrue(AwsSseCUtil.isSseCEnabled(enabled));
    }

    @Test
    public void testValidateAndComputeMd5() throws Exception {
        Map<String, String> props = new HashMap<>();
        props.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        props.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_KEY);

        String md5 = AwsSseCUtil.validateAndGetKeyMd5(props);

        MessageDigest expected = MessageDigest.getInstance("MD5");
        String expectedMd5 = Base64.getEncoder().encodeToString(
                expected.digest(Base64.getDecoder().decode(VALID_KEY)));
        Assertions.assertEquals(expectedMd5, md5);
    }

    @Test
    public void testValidateAcceptsMatchingSuppliedMd5() throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        String correctMd5 = Base64.getEncoder().encodeToString(digest.digest(Base64.getDecoder().decode(VALID_KEY)));

        Map<String, String> props = new HashMap<>();
        props.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        props.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_KEY);
        props.put(CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5, correctMd5);

        Assertions.assertEquals(correctMd5, AwsSseCUtil.validateAndGetKeyMd5(props));
    }

    @Test
    public void testValidateRejectsMismatchedSuppliedMd5() {
        Map<String, String> props = new HashMap<>();
        props.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        props.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_KEY);
        props.put(CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5, "not-the-right-md5");
        Assertions.assertThrows(IllegalArgumentException.class, () -> AwsSseCUtil.validateAndGetKeyMd5(props));
    }

    @Test
    public void testValidateReturnsNullWhenDisabled() {
        Assertions.assertNull(AwsSseCUtil.validateAndGetKeyMd5(new HashMap<>()));

        Map<String, String> none = new HashMap<>();
        none.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "none");
        Assertions.assertNull(AwsSseCUtil.validateAndGetKeyMd5(none));
    }

    @Test
    public void testValidateRejectsUnknownType() {
        Map<String, String> props = new HashMap<>();
        props.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-kms");
        props.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_KEY);
        Assertions.assertThrows(IllegalArgumentException.class, () -> AwsSseCUtil.validateAndGetKeyMd5(props));
    }

    @Test
    public void testValidateRejectsMissingKey() {
        Map<String, String> props = new HashMap<>();
        props.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        Assertions.assertThrows(IllegalArgumentException.class, () -> AwsSseCUtil.validateAndGetKeyMd5(props));
    }

    @Test
    public void testValidateRejectsWrongLengthKey() {
        Map<String, String> props = new HashMap<>();
        props.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        props.put(CloudConfigurationConstants.AWS_S3_SSE_KEY,
                Base64.getEncoder().encodeToString("too-short".getBytes(StandardCharsets.UTF_8)));
        Assertions.assertThrows(IllegalArgumentException.class, () -> AwsSseCUtil.validateAndGetKeyMd5(props));

        props.put(CloudConfigurationConstants.AWS_S3_SSE_KEY,
                Base64.getEncoder().encodeToString("x".repeat(33).getBytes(StandardCharsets.UTF_8)));
        Assertions.assertThrows(IllegalArgumentException.class, () -> AwsSseCUtil.validateAndGetKeyMd5(props));
    }

    @Test
    public void testValidateRejectsNonBase64Key() {
        Map<String, String> props = new HashMap<>();
        props.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        props.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, "not valid base64 !!!");
        Assertions.assertThrows(IllegalArgumentException.class, () -> AwsSseCUtil.validateAndGetKeyMd5(props));
    }

    @Test
    public void testValidateRejectsOrphanKeyWithoutType() {
        // A key (or md5) with no type is a misconfiguration: a typo would silently disable SSE-C, so reject it.
        Map<String, String> noType = new HashMap<>();
        noType.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_KEY);
        Assertions.assertThrows(IllegalArgumentException.class, () -> AwsSseCUtil.validateAndGetKeyMd5(noType));

        Map<String, String> orphanMd5 = new HashMap<>();
        orphanMd5.put(CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5, "some-md5");
        IllegalArgumentException error = Assertions.assertThrows(IllegalArgumentException.class,
                () -> AwsSseCUtil.validateAndGetKeyMd5(orphanMd5));
        Assertions.assertTrue(error.getMessage().contains(CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5));
    }

    @Test
    public void testExplicitNoneTypeDisablesSseCEvenWithStaleKey() {
        // ALTER CATALOG ... SET ("aws.s3.sse.type" = "none") merges via putAll and leaves the old key behind;
        // an explicit 'none' must disable SSE-C rather than fail on the stale key.
        Map<String, String> noneType = new HashMap<>();
        noneType.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "none");
        noneType.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_KEY);
        Assertions.assertFalse(AwsSseCUtil.isSseCEnabled(noneType));
        Assertions.assertNull(AwsSseCUtil.validateAndGetKeyMd5(noneType));
    }

    @Test
    public void testCanonicalizeKeyNormalizesUnpaddedAndWhitespace() {
        Assertions.assertEquals(VALID_KEY, AwsSseCUtil.canonicalizeKey(VALID_KEY));
        Assertions.assertEquals(VALID_KEY, AwsSseCUtil.canonicalizeKey(VALID_KEY.replace("=", "")));
        Assertions.assertEquals(VALID_KEY, AwsSseCUtil.canonicalizeKey("  " + VALID_KEY + "  "));
    }

    @Test
    public void testNullPropertiesHandled() {
        Assertions.assertFalse(AwsSseCUtil.isSseCEnabled(null));
        Assertions.assertNull(AwsSseCUtil.validateAndGetKeyMd5(null));
    }

    @Test
    public void testValidateSseCTls() {
        // No SSE-C: no-op regardless of TLS.
        Map<String, String> noSseC = new HashMap<>();
        noSseC.put(CloudConfigurationConstants.AWS_S3_ENABLE_SSL, "false");
        AwsSseCUtil.validateSseCTls(noSseC);

        // SSE-C with TLS on (default): allowed.
        Map<String, String> tlsOn = new HashMap<>();
        tlsOn.put(CloudConfigurationConstants.AWS_S3_SSE_TYPE, "sse-c");
        tlsOn.put(CloudConfigurationConstants.AWS_S3_SSE_KEY, VALID_KEY);
        AwsSseCUtil.validateSseCTls(tlsOn);

        // SSE-C with enable_ssl = false: rejected.
        Map<String, String> sslOff = new HashMap<>(tlsOn);
        sslOff.put(CloudConfigurationConstants.AWS_S3_ENABLE_SSL, "false");
        Assertions.assertThrows(IllegalArgumentException.class, () -> AwsSseCUtil.validateSseCTls(sslOff));

        // SSE-C with an explicit http:// endpoint (enable_ssl still defaults true): rejected.
        Map<String, String> httpEndpoint = new HashMap<>(tlsOn);
        httpEndpoint.put(CloudConfigurationConstants.AWS_S3_ENDPOINT, "http://minio.example:9000");
        Assertions.assertThrows(IllegalArgumentException.class, () -> AwsSseCUtil.validateSseCTls(httpEndpoint));

        // SSE-C with an https:// endpoint: allowed.
        Map<String, String> httpsEndpoint = new HashMap<>(tlsOn);
        httpsEndpoint.put(CloudConfigurationConstants.AWS_S3_ENDPOINT, "https://minio.example:9000");
        AwsSseCUtil.validateSseCTls(httpsEndpoint);
    }
}
