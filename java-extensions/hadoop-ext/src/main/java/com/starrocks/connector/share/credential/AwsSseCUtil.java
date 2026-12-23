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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;

/**
 * Helpers for S3 Server-Side Encryption with Customer-provided keys (SSE-C), configured through the
 * {@code aws.s3.sse.*} properties.
 */
public class AwsSseCUtil {
    // Value of the Hadoop S3A "fs.s3a.encryption.algorithm" key that selects SSE-C.
    public static final String SSE_C_ALGORITHM_S3A = "SSE-C";
    private static final int SSE_C_KEY_LENGTH_BYTES = 32;

    private AwsSseCUtil() {
    }

    public static boolean isSseCEnabled(Map<String, String> properties) {
        if (properties == null) {
            return false;
        }
        String type = properties.get(CloudConfigurationConstants.AWS_S3_SSE_TYPE);
        return type != null && CloudConfigurationConstants.AWS_S3_SSE_TYPE_SSE_C.equalsIgnoreCase(type.trim());
    }

    /**
     * Validates the SSE-C properties and, when enabled, returns the base64-encoded MD5 computed from the key.
     * A supplied {@code aws.s3.sse.customer_key_md5} must match it. Returns null when SSE-C is not enabled.
     *
     * @throws IllegalArgumentException if the type is unknown, a key/md5 is set without a type, the key is
     *         missing, the key is not a base64-encoded 256-bit value, or a supplied MD5 does not match.
     */
    public static String validateAndGetKeyMd5(Map<String, String> properties) {
        if (properties == null) {
            return null;
        }
        String type = properties.get(CloudConfigurationConstants.AWS_S3_SSE_TYPE);
        // An explicit type = "none" disables SSE-C and leaves any stale key in the merged (putAll) properties
        // alone, so ALTER CATALOG ... SET ("aws.s3.sse.type" = "none") works without an UNSET.
        if (type != null && CloudConfigurationConstants.AWS_S3_SSE_TYPE_NONE.equalsIgnoreCase(type.trim())) {
            return null;
        }
        // A missing/empty type with a stray key or md5 is a typo that would silently disable SSE-C and make
        // every read return encrypted bytes, so reject it.
        if (type == null || type.trim().isEmpty()) {
            String orphanKey = properties.get(CloudConfigurationConstants.AWS_S3_SSE_KEY);
            String orphanMd5 = properties.get(CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5);
            boolean keySet = orphanKey != null && !orphanKey.trim().isEmpty();
            boolean md5Set = orphanMd5 != null && !orphanMd5.trim().isEmpty();
            if (keySet || md5Set) {
                String orphanProperty = keySet
                        ? CloudConfigurationConstants.AWS_S3_SSE_KEY
                        : CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5;
                throw new IllegalArgumentException(String.format(
                        "Property '%s' was set without '%s' = '%s'. Set the type to enable SSE-C, or remove the key.",
                        orphanProperty, CloudConfigurationConstants.AWS_S3_SSE_TYPE,
                        CloudConfigurationConstants.AWS_S3_SSE_TYPE_SSE_C));
            }
            return null;
        }
        if (!CloudConfigurationConstants.AWS_S3_SSE_TYPE_SSE_C.equalsIgnoreCase(type.trim())) {
            throw new IllegalArgumentException(String.format(
                    "Unsupported value '%s' for property '%s'. Only '%s' and '%s' are supported.",
                    type, CloudConfigurationConstants.AWS_S3_SSE_TYPE,
                    CloudConfigurationConstants.AWS_S3_SSE_TYPE_SSE_C,
                    CloudConfigurationConstants.AWS_S3_SSE_TYPE_NONE));
        }

        String key = properties.get(CloudConfigurationConstants.AWS_S3_SSE_KEY);
        if (key == null || key.trim().isEmpty()) {
            throw new IllegalArgumentException(String.format(
                    "Property '%s' is required when '%s' is '%s'.",
                    CloudConfigurationConstants.AWS_S3_SSE_KEY, CloudConfigurationConstants.AWS_S3_SSE_TYPE,
                    CloudConfigurationConstants.AWS_S3_SSE_TYPE_SSE_C));
        }

        byte[] rawKey;
        try {
            rawKey = Base64.getDecoder().decode(key.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(String.format(
                    "Property '%s' must be a base64-encoded 256-bit key.",
                    CloudConfigurationConstants.AWS_S3_SSE_KEY), e);
        }
        if (rawKey.length != SSE_C_KEY_LENGTH_BYTES) {
            throw new IllegalArgumentException(String.format(
                    "Property '%s' must decode to a 256-bit (32-byte) key, but got %d bytes.",
                    CloudConfigurationConstants.AWS_S3_SSE_KEY, rawKey.length));
        }

        String computedMd5 = computeMd5(rawKey);
        String suppliedMd5 = properties.get(CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5);
        if (suppliedMd5 != null && !suppliedMd5.trim().isEmpty() && !suppliedMd5.trim().equals(computedMd5)) {
            throw new IllegalArgumentException(String.format(
                    "Property '%s' does not match the MD5 of the key in '%s'. Omit '%s' to have it computed "
                            + "automatically; when rotating the key with ALTER CATALOG, also set '%s' to the new "
                            + "key's MD5 or to '' (there is no UNSET).",
                    CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5, CloudConfigurationConstants.AWS_S3_SSE_KEY,
                    CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5, CloudConfigurationConstants.AWS_S3_SSE_KEY_MD5));
        }
        return computedMd5;
    }

    /**
     * Rejects SSE-C over a non-TLS connection: the customer key travels on every request, so S3 requires HTTPS
     * and sending it over plain HTTP would expose it. Checks both {@code aws.s3.enable_ssl} and an explicit
     * {@code http://} scheme in {@code aws.s3.endpoint} (enable_ssl stays true by default even when the
     * endpoint is http://). No-op when SSE-C is not requested.
     */
    public static void validateSseCTls(Map<String, String> properties) {
        if (!isSseCEnabled(properties)) {
            return;
        }
        boolean enableSSL = Boolean.parseBoolean(
                properties.getOrDefault(CloudConfigurationConstants.AWS_S3_ENABLE_SSL, "true"));
        if (!enableSSL) {
            throw new IllegalArgumentException(String.format(
                    "SSE-C ('%s' = '%s') requires TLS; set '%s' to true (or remove it).",
                    CloudConfigurationConstants.AWS_S3_SSE_TYPE, CloudConfigurationConstants.AWS_S3_SSE_TYPE_SSE_C,
                    CloudConfigurationConstants.AWS_S3_ENABLE_SSL));
        }
        String endpoint = properties.get(CloudConfigurationConstants.AWS_S3_ENDPOINT);
        if (endpoint != null && endpoint.trim().toLowerCase(Locale.ROOT).startsWith("http://")) {
            throw new IllegalArgumentException(String.format(
                    "SSE-C ('%s' = '%s') requires TLS, but '%s' = '%s' uses plaintext HTTP; use an https:// endpoint.",
                    CloudConfigurationConstants.AWS_S3_SSE_TYPE, CloudConfigurationConstants.AWS_S3_SSE_TYPE_SSE_C,
                    CloudConfigurationConstants.AWS_S3_ENDPOINT, endpoint));
        }
    }

    /**
     * Returns the key re-encoded as canonical padded base64. The key must already have passed
     * {@link #validateAndGetKeyMd5}.
     */
    public static String canonicalizeKey(String key) {
        byte[] rawKey = Base64.getDecoder().decode(key.trim());
        return Base64.getEncoder().encodeToString(rawKey);
    }

    // Base64-encoded MD5 of the raw key bytes, for the customer-key-MD5 header.
    public static String computeMd5(byte[] rawKey) {
        try {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            return Base64.getEncoder().encodeToString(md5.digest(rawKey));
        } catch (NoSuchAlgorithmException e) {
            // MD5 is guaranteed to be available on every JVM.
            throw new IllegalStateException("MD5 algorithm is unavailable", e);
        }
    }
}
